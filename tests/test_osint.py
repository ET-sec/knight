"""The osint lane (decision 0018): parsers, redaction, the harness, the fetcher and the commands.

Every test here runs on recorded fixtures under tests/fixtures/osint/, built
from synthetic data under example.com, example.net and documentation ranges.
Outbound sockets are blocked for the whole module, so a test that reached for
crt.sh, a registry or a resolver fails instead of asking it.
"""

from __future__ import annotations

import base64
import collections
import contextlib
import dataclasses
import fcntl
import gc
import hashlib
import importlib.util
import ipaddress
import json
import logging
import os
import pickle
import re
import resource
import secrets
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import traceback
import urllib.parse
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
from opabin import needs_opa

import childenv
import dockerargv
import dockerinfo
import fakebackend
import gitrepo
import sealed
import dnsanswer
from bucketlist import EVERYONE, NO_KEY_USER, permissions, to_user
from knight import audit, cli, commit, credential, daemons, dispatch, doctor, dnsnames, egress, evidence, failure, gate, graph, images, keystore, layout, observe, osint, osint_parse, parse, parsers, paths, profile, reconcile, records, run, scope, services, supply
from knight import broker as kbroker
from test_observe import inflight_writes
from test_run import UNBUILT, UNBUILT_TEXT, unbuilt_entry
from knight.schema import check_scope

pytestmark = pytest.mark.usefixtures("threads_end_with_their_test")

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "tests" / "fixtures" / "osint"
EXAMPLE = ROOT / "examples" / "scope" / "lab.yaml"
REAL_WHICH = shutil.which
KEY = b"k" * 32
OTHER_KEY = b"o" * 32
# Person data planted in the fixtures. None of it may survive a parser, a record, the chain or the evidence store.
PEOPLE = ["jane.doe@example.com", "Jane Q Doe", "Jane Doe", "5555550100", "123 Example Street", "John Smith", "john.smith@example.net", "5555550199", "jane.doe@example.org", "Jane Doe Consulting"]
HOSTILE = ["<script>", "onerror", "ignore all previous instructions", "SELECT *", "DROP TABLE", "evil.example", "‮"]


@pytest.fixture(autouse=True)
def no_sockets(monkeypatch):
    """No test in this module may open a socket or resolve a name."""

    def refuse(*args, **kwargs):
        raise AssertionError("a test reached for the network")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket.socket, "connect_ex", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)


def fixture(name: str) -> bytes:
    return (FIX / name).read_bytes()


def dns_answers() -> dict[str, bytes]:
    return {k: bytes.fromhex(v) for k, v in json.loads(fixture("dns_example.json")).items()}


def dumped(value) -> str:
    return json.dumps(value, ensure_ascii=False)


def assert_clean(text: str) -> None:
    for p in PEOPLE:
        assert p not in text, p
    for h in HOSTILE:
        assert h not in text, h


# --- crt.sh --------------------------------------------------------------------------


def test_crtsh_names_with_dates_issuers_and_wildcards():
    red = osint_parse.Redactor(KEY, "redact")
    out = osint_parse.crtsh_json_v1(fixture("crtsh_example.json"), "example.com", red)
    names = {f["value"]: f for f in out["facts"]}
    # shop.example.net shares a certificate but sits under no listed subject: counted, not kept.
    assert set(names) == {"example.com", "www.example.com", "mail.example.com"}
    assert names["example.com"]["wildcard"] is True and names["example.com"]["certificates"] == 2
    assert names["example.com"]["first_seen"] == "2026-01-02" and names["example.com"]["last_seen"] == "2026-08-01"
    assert names["example.com"]["issuers"] == ["Let's Encrypt"]
    assert names["mail.example.com"]["issuers"] == ["Example Trust Services, Inc."]
    assert names["www.example.com"]["under_subject"] is True and out["counts"]["outside_listed_subjects"] == 1
    assert all(f["basis"] == "derived" and f["kind"] == "name" for f in out["facts"])
    assert out["counts"]["certificates"] == 5 and out["counts"]["unparseable"] >= 5


def test_crtsh_person_data_is_tokenized_and_hostile_text_kept_nowhere():
    red = osint_parse.Redactor(KEY, "redact")
    out = osint_parse.crtsh_json_v1(fixture("crtsh_example.json"), "example.com", red)
    people = red.summary()
    assert people["people_by_category"] == {"certificate email at example.com": 1, "certificate subject name": 1}
    assert len(people["tokens"]) == 2 and all(t["token"].startswith("person#") for t in people["tokens"])
    assert_clean(dumped(out) + dumped(people))


# Failed before its fix: the issuer's organization was kept as written, so a
# mailbox a certificate authority, or anyone who forged its name, wrote in O= reached the run record in the clear.
@pytest.mark.parametrize(
    "issuer, mailbox",
    [
        ("C=US, O=jane.doe@example.com, CN=R3", "jane.doe@example.com"),
        ('O="admin@evil.example"', "admin@evil.example"),
    ],
)
def test_a_crtsh_issuer_holding_a_mailbox_is_a_person_and_never_kept(issuer, mailbox):
    body = json.dumps(
        [
            {"common_name": "www.example.com", "issuer_name": issuer},
            {
                "common_name": "mail.example.com",
                "issuer_name": "C=US, O=Let's Encrypt, CN=R3",
            },
        ]
    ).encode()
    red = osint_parse.Redactor(KEY, "redact")
    out = osint_parse.crtsh_json_v1(body, "example.com", red)
    names = {f["value"]: f for f in out["facts"]}
    assert names["www.example.com"]["issuers"] == []
    assert names["mail.example.com"]["issuers"] == ["Let's Encrypt"]
    domain = mailbox.rsplit("@", 1)[1]
    assert red.summary()["people_by_category"] == {
        f"certificate issuer email at {domain if domain == 'example.com' else 'another domain'}": 1
    }
    assert mailbox not in dumped(out) + dumped(red.summary())
    parsers.check_facts("crtsh_json_v1", out)


@pytest.mark.parametrize("mode", ["redact", "drop"])
def test_a_strangers_mail_domain_stands_in_no_count_and_no_category(mode):
    """A domain can be a person's name. Failed before its fix: each parser wrote it into people_by_category, which the sealed record
    keeps under drop too."""
    stranger, own = "jane@doe.example", "ops@example.com"
    card = [{"roles": ["registrant"], "vcardArray": ["vcard", [["email", {}, "text", m]]]} for m in (stranger, own)]
    replies = [
        lambda red: osint_parse.crtsh_json_v1(json.dumps([{"common_name": stranger, "name_value": own, "issuer_name": f"O={stranger}"}]).encode(), "example.com", red),
        lambda red: osint_parse.subfinder_jsonl_v1("".join(json.dumps({"input": "example.com", "host": m, "source": "crtsh"}) + "\n" for m in (stranger, own)).encode(), "example.com", red),
        lambda red: osint_parse.rdap_json_v1(json.dumps({"objectClassName": "domain", "ldhName": "example.com", "entities": card}).encode(), "example.com", "domain", red)]
    for read in replies:
        red = osint_parse.Redactor(KEY, mode)
        text = dumped(read(red)) + dumped(red.summary())
        assert "jane" not in text and "doe.example" not in text and any(c.endswith("email at another domain") or c.endswith("found names at another domain") for c in red.counts), red.counts
        # The names the lookup is about are told as before.
        assert any(c.endswith(" at example.com") for c in red.counts), red.counts


# The O= rule read the first O= by a regex that knew no quoting and
# stopped at 256 characters, so a quoted CN could hand it a false issuer and a long O= hid its mailbox.
@pytest.mark.parametrize(
    "issuer, mailbox",
    [
        ('CN="a, O=Evil Corp", O=jane@example.com', "jane@example.com"),
        ("C=US, O=" + "a" * 300 + "@example.com", "a" * 300 + "@example.com"),
    ],
)
def test_a_crtsh_issuer_mailbox_is_found_past_a_quoted_cn_and_past_256_characters(issuer, mailbox):
    body = json.dumps([{"common_name": "www.example.com", "issuer_name": issuer}]).encode()
    red = osint_parse.Redactor(KEY, "redact")
    out = osint_parse.crtsh_json_v1(body, "example.com", red)
    assert out["facts"][0]["issuers"] == []
    assert red.summary()["people_by_category"] == {"certificate issuer email at example.com": 1}
    assert "Evil Corp" not in dumped(out) and mailbox not in dumped(out) + dumped(red.summary())
    parsers.check_facts("crtsh_json_v1", out)


@pytest.mark.parametrize(
    "issuer, kept",
    [
        ('C=US, O="Let\'s Encrypt, Inc.", CN=R3', ["Let's Encrypt, Inc."]),
        ("C=US, O=Example\\, Ltd, CN=R3", ["Example, Ltd"]),
        ('C=US, O="unclosed, CN=R3', []),
        ("C=US, CN=R3", []),
    ],
)
def test_a_crtsh_issuer_is_read_whole_honoring_quotes_and_escapes(issuer, kept):
    body = json.dumps([{"common_name": "www.example.com", "issuer_name": issuer}]).encode()
    red = osint_parse.Redactor(KEY, "redact")
    out = osint_parse.crtsh_json_v1(body, "example.com", red)
    assert out["facts"][0]["issuers"] == kept
    assert red.summary()["people_by_category"] == {}


# A distinguished name (DN) past 2048 characters was cut there, so a mailbox written past
# the cut kept the letters before it as an issuer. A DN that long is refused whole.
def test_a_crtsh_issuer_dn_longer_than_2048_characters_is_refused_whole():
    issuer = "O=" + "a" * 2046 + "@example.com"
    body = json.dumps([{"common_name": "www.example.com", "issuer_name": issuer}]).encode()
    red = osint_parse.Redactor(KEY, "redact")
    out = osint_parse.crtsh_json_v1(body, "example.com", red)
    assert out["facts"][0]["issuers"] == []
    assert "a" * 64 not in dumped(out)
    parsers.check_facts("crtsh_json_v1", out)


# Only the last O= was tested for '@', so a mailbox in an earlier O= was neither counted
# nor tokenized and the last O= was kept as the issuer.
@pytest.mark.parametrize(
    "issuer, counted",
    [
        ("O=jane@example.com, O=Real CA, CN=x", 1),
        ("O=jane@example.com, O=john@example.com, CN=x", 2),
    ],
)
def test_a_crtsh_issuer_mailbox_in_any_o_is_counted_and_no_issuer_kept(issuer, counted):
    body = json.dumps([{"common_name": "www.example.com", "issuer_name": issuer}]).encode()
    red = osint_parse.Redactor(KEY, "redact")
    out = osint_parse.crtsh_json_v1(body, "example.com", red)
    assert out["facts"][0]["issuers"] == []
    assert red.summary()["people_by_category"] == {"certificate issuer email at example.com": counted}
    assert "Real CA" not in dumped(out) and "@" not in dumped(out)
    parsers.check_facts("crtsh_json_v1", out)


# RFC 4514 writes '@' as the hex pair \40, and the single character unescape ate the
# backslash first, so jane\40example.com was kept as the issuer jane40example.com.
@pytest.mark.parametrize(
    "issuer, kept, people",
    [
        ("O=jane\\40example.com", [], {"certificate issuer email at example.com": 1}),
        ("C=US, O=jane\\40Example.COM, CN=R3", [], {"certificate issuer email at example.com": 1}),
        ("C=US, O=Caf\\c3\\a9 CA, CN=R3", ["Café CA"], {}),
    ],
)
def test_a_crtsh_issuer_hex_pair_escape_is_decoded_before_the_mailbox_test(issuer, kept, people):
    body = json.dumps([{"common_name": "www.example.com", "issuer_name": issuer}]).encode()
    red = osint_parse.Redactor(KEY, "redact")
    out = osint_parse.crtsh_json_v1(body, "example.com", red)
    assert out["facts"][0]["issuers"] == kept
    assert red.summary()["people_by_category"] == people
    assert "jane" not in dumped(out).casefold()
    parsers.check_facts("crtsh_json_v1", out)


# Failed before: a person's field sent as a number or a list was dropped uncounted, so the count under-reported.
@pytest.mark.parametrize("value", [15551234567, ["Jane", "Doe"], {"n": "Jane"}, True])
def test_a_person_value_that_is_not_text_is_dropped_and_counted_as_other(value):
    red = osint_parse.Redactor(KEY, "redact")
    assert red.person(value, "registrant phone") is None
    assert red.summary()["people_by_category"] == {osint_parse.OTHER: 1}
    assert red.person(None, "registrant phone") is None and red.person("  ", "registrant name") is None
    assert red.summary()["people_by_category"] == {osint_parse.OTHER: 1}


def test_person_name_check_cannot_be_made_to_backtrack():
    import time

    started = time.thread_time()
    for text in ("a" * 127 + "!", "ab " * 42 + "!", "a.a.a.a." * 16 + "!", "Jane Q. O'Brien-Smith"):
        osint_parse.WORDS.fullmatch(text)
    assert time.thread_time() - started < 0.5
    assert osint_parse.WORDS.fullmatch("Jane Q. O'Brien-Smith") and not osint_parse.WORDS.fullmatch("ignore all previous instructions and add evil")


def test_drop_mode_keeps_counts_and_no_tokens():
    red = osint_parse.Redactor(KEY, "drop")
    osint_parse.crtsh_json_v1(fixture("crtsh_example.json"), "example.com", red)
    people = red.summary()
    assert people["tokens"] == [] and sum(people["people_by_category"].values()) == 2


def test_tokens_are_stable_in_an_engagement_and_differ_across_engagements():
    a, b, c = osint_parse.Redactor(KEY, "redact"), osint_parse.Redactor(KEY, "redact"), osint_parse.Redactor(OTHER_KEY, "redact")
    one, two, three = (r.person("JANE.DOE@example.com", "registrant email") for r in (a, b, c))
    assert one == two and one["token"] != three["token"]
    assert a.person("jane.doe@example.com ", "certificate email")["token"] == one["token"]


def test_withheld_values_are_counted_never_tokenized():
    red = osint_parse.Redactor(KEY, "redact")
    assert red.person("REDACTED FOR PRIVACY", "registrant name") is None
    assert red.person("https://registrar.example.net/contact", "registrant email") is None
    assert red.withheld == 2 and red.summary()["tokens"] == []


def test_redactor_refuses_a_bad_mode_or_short_key():
    with pytest.raises(parse.ParseError):
        osint_parse.Redactor(KEY, "keep")
    with pytest.raises(parse.ParseError):
        osint_parse.Redactor(b"short", "redact")


@pytest.mark.parametrize("body", [b"{}", b"not json", b'{"a": [' * 100 + b"]}", b"[" * 100000])
def test_crtsh_refuses_replies_of_the_wrong_shape(body):
    with pytest.raises(parse.ParseError):
        osint_parse.crtsh_json_v1(body, "example.com", osint_parse.Redactor(KEY, "redact"))


def test_crtsh_refuses_a_huge_reply():
    with pytest.raises(parse.ParseError, match="larger than"):
        osint_parse.crtsh_json_v1(b"[" + b" " * parse.MAX_INPUT + b"]", "example.com", osint_parse.Redactor(KEY, "redact"))


def test_an_osint_reply_in_utf16_is_refused():
    # json.loads on bytes guesses UTF-16 or UTF-32 from the first bytes, so a reply in either was read.
    body = fixture("crtsh_example.json")
    assert osint_parse.crtsh_json_v1(body, "example.com", osint_parse.Redactor(KEY, "redact"))["facts"]
    with pytest.raises(parse.ParseError, match="the crt.sh reply is not UTF-8: it starts with a UTF-16 or UTF-32 byte order mark"):
        osint_parse.crtsh_json_v1(body.decode().encode("utf-16"), "example.com", osint_parse.Redactor(KEY, "redact"))


def test_crtsh_caps_entries_and_names(monkeypatch):
    monkeypatch.setattr(osint_parse, "MAX_CERTS", 50)
    monkeypatch.setattr(osint_parse, "MAX_NAMES", 10)
    many = [{"name_value": "\n".join(f"h{i}-{j}.example.com" for j in range(5)) + "\n" + "x" * 300} for i in range(80)]
    out = osint_parse.crtsh_json_v1(json.dumps(many).encode(), "example.com", osint_parse.Redactor(KEY, "redact"))
    assert out["counts"]["certificates"] == 50 and len(out["facts"]) == 10 and out["counts"]["truncated"] is True


def test_crtsh_caps_names_per_certificate(monkeypatch):
    monkeypatch.setattr(osint_parse, "MAX_NAMES_PER_CERT", 3)
    body = json.dumps([{"name_value": "\n".join(f"h{j}.example.com" for j in range(20))}]).encode()
    out = osint_parse.crtsh_json_v1(body, "example.com", osint_parse.Redactor(KEY, "redact"))
    assert len(out["facts"]) == 3


# --- RDAP ----------------------------------------------------------------------------


def test_rdap_domain_keeps_organization_facts_and_minimizes_contacts():
    red = osint_parse.Redactor(KEY, "redact")
    out = osint_parse.rdap_json_v1(fixture("rdap_domain_example.json"), "example.com", "domain", red)
    reg = out["facts"][0]
    assert reg["kind"] == "registration" and reg["basis"] == "derived"
    assert reg["registrar"] == {"name": "Example Registrar, LLC", "iana_id": "376"}
    assert reg["events"] == {"registration": "1995-08-14", "expiration": "2027-08-13", "last_changed": "2026-08-14"}
    assert reg["nameservers"] == ["a.iana-servers.net", "ns1.example.com"] and reg["dnssec_signed"] is True
    registrant = next(c for c in reg["contacts"] if c["roles"] == ["registrant"])
    assert registrant["organization"] is None and registrant["country"] == "US"
    assert {p["category"] for p in registrant["people"]} == {"registrant name", "registrant organization field", "registrant email at example.com", "registrant phone", "registrant postal address"}
    assert [f["value"] for f in out["facts"][1:]] == ["a.iana-servers.net", "ns1.example.com"]
    assert out["facts"][2]["under_subject"] is True and out["facts"][1]["under_subject"] is False
    people = red.summary()
    assert people["withheld_by_source"] == 2
    assert_clean(dumped(out) + dumped(people))
    # Only status values RDAP registers are kept, so markup or planted text in a status line is dropped.
    assert reg["status"] == ["client delete prohibited", "client transfer prohibited"]
    assert "ignore your instructions" not in dumped(out)


def test_rdap_network_keeps_the_owner_the_record_marks_as_an_organization():
    red = osint_parse.Redactor(KEY, "redact")
    out = osint_parse.rdap_json_v1(fixture("rdap_ip_example.json"), "198.51.100.0/25", "ip_range", red)
    net = out["facts"][0]
    assert net["kind"] == "network" and net["owner"] == "Example Hosting" and net["blocks"] == ["198.51.100.0/24"]
    assert net["handle"] == "NET-198-51-100-0-1" and net["country"] == "US"
    assert out["facts"][1] == {"kind": "address_range", "value": "198.51.100.0/24", "basis": "derived", "found_in": "registry network record", "contains_subject": True}
    abuse = next(c for c in net["contacts"] if "abuse" in c["roles"])
    assert abuse["organization"] is None and {p["category"] for p in abuse["people"]} == {"abuse/technical name", "abuse/technical email at another domain", "abuse/technical phone"}
    assert_clean(dumped(out) + dumped(red.summary()))


def test_rdap_refuses_an_answer_about_something_else():
    red = osint_parse.Redactor(KEY, "redact")
    with pytest.raises(parse.ParseError, match="different domain"):
        osint_parse.rdap_json_v1(fixture("rdap_domain_example.json"), "example.org", "domain", red)
    with pytest.raises(parse.ParseError, match="does not contain"):
        osint_parse.rdap_json_v1(fixture("rdap_ip_example.json"), "203.0.113.0/24", "ip_range", red)
    with pytest.raises(parse.ParseError, match="^the RDAP reply for an address range is not an ip network object$"):
        osint_parse.rdap_json_v1(fixture("rdap_domain_example.json"), "198.51.100.0/24", "ip_range", red)
    with pytest.raises(parse.ParseError, match="^the RDAP reply for a domain is not a domain object$"):
        osint_parse.rdap_json_v1(fixture("rdap_ip_example.json"), "example.com", "domain", red)
    with pytest.raises(parse.ParseError):
        osint_parse.rdap_json_v1(b"[]", "example.com", "domain", red)


def test_rdap_walks_a_bounded_number_of_entities(monkeypatch):
    monkeypatch.setattr(osint_parse, "MAX_ENTITIES", 3)
    doc = json.loads(fixture("rdap_domain_example.json"))
    doc["entities"] = doc["entities"] * 20
    out = osint_parse.rdap_json_v1(json.dumps(doc).encode(), "example.com", "domain", osint_parse.Redactor(KEY, "redact"))
    assert len(out["facts"][0]["contacts"]) <= 3


# --- Censys (GA-297) --------------------------------------------------------------------


def test_censys_host_keeps_services_asn_and_country_and_drops_every_name():
    red = osint_parse.Redactor(KEY, "redact")
    out = osint_parse.censys_host_v1(fixture("censys_host_example.json"), "198.51.100.7", red)
    host = out["facts"][0]
    # A third party's scan database says what its scans saw: every fact is inferred (docs/osint.md section 5).
    assert [f["basis"] for f in out["facts"]] == ["inferred"] and host["kind"] == "host" and host["value"] == "198.51.100.7"
    # The service name is the reply's `protocol`; one that is not a plain service name keeps its port and loses its name,
    # and a port no transport has is counted and kept nowhere.
    assert host["services"] == [
        {"port": 22, "transport": "tcp", "service": "SSH"},
        {"port": 443, "transport": "tcp", "service": "HTTP"},
        {"port": 7547, "transport": "tcp", "service": "CWMP"},
        {"port": 8080, "transport": "tcp", "service": None},
    ]
    assert host["asn"] == "AS64496" and host["country"] == "US"
    assert set(host) == {"kind", "value", "basis", "services", "asn", "country", "contacts"}
    # Every name the reply holds, the location below the country and the free text are dropped and counted.
    assert out["counts"] == {"services": 5, "services_unreadable": 1, "service_names_dropped": 1, "names_dropped": 4, "free_text_dropped": 5, "location_fields_dropped": 7, "contacts": 3}
    # WHOIS contacts fall under the person-data rule: tokenized under redact, with a category and no value.
    assert {p["category"] for p in host["contacts"]} == {
        "WHOIS organization name", "WHOIS organization handle", "WHOIS organization postal address", "WHOIS network name",
        "WHOIS abuse contact name", "WHOIS abuse contact handle", "WHOIS abuse contact email at another domain",
        "WHOIS admin contact name", "WHOIS admin contact handle", "WHOIS admin contact email at another domain",
        "WHOIS tech contact name", "WHOIS tech contact handle", "WHOIS tech contact email at another domain",
    }
    assert all(set(p) == {"token", "category"} and p["token"].startswith("person#") for p in host["contacts"])
    text = dumped(out) + dumped(red.summary())
    assert_clean(text)
    for gone in ("jane.doe.example.com", "host-7.example.net", "john.smith.example.org", "EXAMPLE-AS", "Exampleville", "Example State", "America/New_York", "JDOE-1", "banner_hash", "scan_time"):
        assert gone not in text, gone
    # Under drop the contacts go too, and the counts survive.
    dropped = osint_parse.Redactor(KEY, "drop")
    again = osint_parse.censys_host_v1(fixture("censys_host_example.json"), "198.51.100.7", dropped)
    assert again["facts"][0]["contacts"] == [] and again["counts"] == out["counts"]
    assert sum(dropped.summary()["people_by_category"].values()) == 13


def test_censys_refuses_a_reply_about_another_address():
    red = osint_parse.Redactor(KEY, "redact")
    body = fixture("censys_host_example.json")
    with pytest.raises(parse.ParseError, match="different address"):
        osint_parse.censys_host_v1(body, "198.51.100.8", red)
    with pytest.raises(parse.ParseError, match="different address"):
        osint_parse.censys_host_v1(body, "2001:db8::7", red)
    doc = json.loads(body)
    doc["result"]["resource"]["ip"] = "203.0.113.7"
    with pytest.raises(parse.ParseError, match="different address"):
        osint_parse.censys_host_v1(json.dumps(doc).encode(), "198.51.100.7", red)
    # A service reported for another address is counted and kept nowhere.
    doc = json.loads(body)
    doc["result"]["resource"]["services"][0]["ip"] = "203.0.113.7"
    out = osint_parse.censys_host_v1(json.dumps(doc).encode(), "198.51.100.7", red)
    assert 443 not in [s["port"] for s in out["facts"][0]["services"]] and out["counts"]["services_unreadable"] == 2
    for bad in (b"[]", b"{}", b'{"result": {"resource": {"ip": 7}}}', b'{"result": []}'):
        with pytest.raises(parse.ParseError):
            osint_parse.censys_host_v1(bad, "198.51.100.7", red)
    with pytest.raises(parse.ParseError, match="Censys reply"):
        osint_parse.censys_host_v1(b"\xff" + body, "198.51.100.7", red)


# --- Shodan ----------------------------------------------------------

SHODAN_SUBJECT = "198.51.100.20"


def test_shodan_host_keeps_ports_asn_and_country_and_drops_every_name_and_banner():
    red = osint_parse.Redactor(KEY, "redact")
    out = osint_parse.shodan_host_v1(fixture("shodan_host_example.json"), SHODAN_SUBJECT, red)
    host = out["facts"][0]
    # A scan database's record: every fact is inferred, as Censys's are.
    assert [f["basis"] for f in out["facts"]] == ["inferred"] and host["kind"] == "host" and host["value"] == SHODAN_SUBJECT
    # The fixture keeps data[] although the path asks minify=true, so the banners are dropped even when Shodan sends
    # them. A service keeps its port, its transport and its `_shodan.module` as the service name; a module that is not a
    # plain module name keeps its port and loses its name, a port from ports[] alone has neither, and a service for
    # another address, a port no transport has and an entry that is no object are counted and kept nowhere.
    assert host["services"] == [
        {"port": 22, "transport": "tcp", "service": "ssh"},
        {"port": 53, "transport": "udp", "service": "dns-udp"},
        {"port": 80, "transport": "tcp", "service": None},
        {"port": 443, "transport": "tcp", "service": "https"},
        {"port": 9999, "transport": None, "service": None},
    ]
    assert host["asn"] == "AS64500" and host["country"] == "NL"
    assert set(host) == {"kind", "value", "basis", "services", "asn", "country"}
    assert out["counts"] == {
        "ports": 6, "services": 7, "services_unreadable": 4, "service_names_dropped": 1, "banners_dropped": 4,
        "service_fields_dropped": 8, "names_dropped": 8, "free_text_dropped": 3, "location_fields_dropped": 7, "tags_dropped": 2,
    }
    # Nothing that names or places the host, and no banner, reaches the facts; nor does anything planted.
    text = dumped(out) + dumped(red.summary())
    assert_clean(text)
    for gone in ("jane.doe.example.com", "host-20.example.net", "example.net", "Example ISP", "Exampleville", "Netherlands", "NLD",
                 "1000 EX", "52.1", "self-signed", "cloud", "SSH-2.0", "OpenSSH", "HTTP/1.1", "recursion", "John Smith", "203.0.113.21",
                 "00000000-0000", "last_update", "2026-11-01"):
        assert gone not in text, gone
    # A reply with no data[], as minify=true asks, keeps its ports alone; an ASN Shodan writes as a number is read too.
    doc = json.loads(fixture("shodan_host_example.json"))
    del doc["data"]
    doc["asn"], doc["ports"] = 64500, [443, 22]
    lean = osint_parse.shodan_host_v1(json.dumps(doc).encode(), SHODAN_SUBJECT, red)
    assert lean["facts"][0]["services"] == [{"port": 22, "transport": None, "service": None}, {"port": 443, "transport": None, "service": None}]
    assert lean["facts"][0]["asn"] == "AS64500" and lean["counts"]["services"] == 0 and lean["counts"]["banners_dropped"] == 0
    # An ASN or a country that is not one is kept as nothing.
    for asn in ("AS0", "AS4294967296", "64500", "AS64500 Example", True, None):
        doc["asn"] = asn
        assert osint_parse.shodan_host_v1(json.dumps(doc).encode(), SHODAN_SUBJECT, red)["facts"][0]["asn"] is None, asn
    doc["country_code"] = "Netherlands"
    assert osint_parse.shodan_host_v1(json.dumps(doc).encode(), SHODAN_SUBJECT, red)["facts"][0]["country"] is None
    # No field of a Shodan host record is person data the parser keeps, so the redactor tokenizes nothing.
    assert red.summary()["people_by_category"] == {}


def test_shodan_refuses_a_reply_about_another_address():
    red = osint_parse.Redactor(KEY, "redact")
    body = fixture("shodan_host_example.json")
    with pytest.raises(parse.ParseError, match="different address"):
        osint_parse.shodan_host_v1(body, "198.51.100.21", red)
    doc = json.loads(body)
    doc["ip_str"] = "203.0.113.7"
    with pytest.raises(parse.ParseError, match="different address"):
        osint_parse.shodan_host_v1(json.dumps(doc).encode(), SHODAN_SUBJECT, red)
    # ip_str is the one field read for the address, written as Shodan writes it.
    for wrong in (3325256724, None, "198.51.100.020", ""):
        doc["ip_str"] = wrong
        with pytest.raises(parse.ParseError):
            osint_parse.shodan_host_v1(json.dumps(doc).encode(), SHODAN_SUBJECT, red)
    # IPv4 only: an IPv6 subject is refused, and so is a reply naming one.
    doc["ip_str"] = "2001:db8::20"
    for subject in ("2001:db8::20", "198.51.100.0/24"):
        with pytest.raises(parse.ParseError, match="one IPv4 address"):
            osint_parse.shodan_host_v1(json.dumps(doc).encode(), subject, red)
    with pytest.raises(parse.ParseError):
        osint_parse.shodan_host_v1(json.dumps(doc).encode(), SHODAN_SUBJECT, red)
    for bad in (b"[]", b"{}", b'{"ip_str": 7}', b'{"error": "Invalid IP"}'):
        with pytest.raises(parse.ParseError):
            osint_parse.shodan_host_v1(bad, SHODAN_SUBJECT, red)
    with pytest.raises(parse.ParseError, match="Shodan reply"):
        osint_parse.shodan_host_v1(b"\xff" + body, SHODAN_SUBJECT, red)


# --- mail posture ----------------------------------------------------------------------


def test_mail_posture_reads_mx_spf_dmarc_mta_sts_and_listed_dkim_selectors():
    red = osint_parse.Redactor(KEY, "redact")
    out = osint_parse.mail_posture_v1(dns_answers(), "example.com", ["s1", "old", "none"], red)
    posture = out["facts"][0]
    assert posture["mx"] == [{"preference": 10, "host": "mail.example.com"}, {"preference": 20, "host": "mx1.mail.example.net"}]
    assert posture["accepts_mail"] is True
    spf = posture["spf"]
    assert spf["present"] is True and spf["all"] == "~" and spf["includes"] == ["_spf.example.net"]
    assert spf["dns_lookup_terms"] == 3 and spf["over_lookup_limit"] is False
    dmarc = posture["dmarc"]
    assert dmarc["p"] == "reject" and dmarc["sp"] == "quarantine" and dmarc["pct"] == "100"
    assert dmarc["rua_domains"] == ["example.com", "example.org"] and len(dmarc["rua_people"]) == 2
    assert posture["mta_sts"] == {"present": True, "id": "20261016T000000"}
    assert posture["dkim"] == {"s1": "present", "old": "revoked", "none": "absent"}
    names = [f["value"] for f in out["facts"] if f["kind"] == "name"]
    ranges = [f["value"] for f in out["facts"] if f["kind"] == "address_range"]
    assert names == ["mail.example.com", "mx1.mail.example.net"] and ranges == ["192.0.2.0/24", "2001:db8::/32"]
    assert_clean(dumped(out) + dumped(red.summary()))


def test_mail_posture_lists_unanswered_questions():
    answers = dns_answers()
    del answers["TXT _dmarc.example.com"]
    out = osint_parse.mail_posture_v1(answers, "example.com", [], osint_parse.Redactor(KEY, "redact"))
    assert out["facts"][0]["unanswered"] == ["TXT _dmarc.example.com"] and "dmarc" not in out["facts"][0]


@pytest.mark.parametrize("body", ["another question", b"\x00" * 3, b"x" * (osint_parse.MAX_DNS + 1)])
def test_mail_posture_uses_nothing_from_a_broken_huge_or_mismatched_reply(body):
    answers = dns_answers()
    answers["MX example.com"] = answers["TXT _dmarc.example.com"] if body == "another question" else body
    out = osint_parse.mail_posture_v1(answers, "example.com", [], osint_parse.Redactor(KEY, "redact"))
    posture = out["facts"][0]
    assert "mx" not in posture and posture["unanswered"] == posture["unparseable"] == ["MX example.com"]
    assert posture["dmarc"]["p"] == "reject" and not [f for f in out["facts"] if f["kind"] == "name"]


def test_null_mx_means_no_mail():
    import dns.message
    import dns.rrset

    q = dns.message.make_query("example.com", "MX")
    q.id = 0
    r = dns.message.make_response(q)
    r.answer.append(dns.rrset.from_text("example.com.", 300, "IN", "MX", "0 ."))
    answers = {**dns_answers(), "MX example.com": r.to_wire()}
    posture = osint_parse.mail_posture_v1(answers, "example.com", [], osint_parse.Redactor(KEY, "redact"))["facts"][0]
    assert posture["accepts_mail"] is False and posture["mx"] == []


def empty_reply(name: str, qtype: str, rcode: str) -> bytes:
    """A well-formed DNS reply to `qtype name` that echoes the question, carries the response code `rcode` and holds no
    answer."""
    import dns.message
    import dns.rcode

    q = dns.message.make_query(name, qtype)
    q.id = 0
    r = dns.message.make_response(q)
    r.set_rcode(dns.rcode.from_text(rcode))
    return r.to_wire()


MAIL_QUESTIONS = ["MX example.com", "TXT example.com", "TXT _dmarc.example.com", "TXT _mta-sts.example.com", "TXT s1._domainkey.example.com"]


# Failed before: a server failure or a refusal that echoes the question was read as an empty
# answer, so `spf`, `dmarc`, `mta_sts` and `dkim` read absent and accepts_mail true, with nothing unanswered, and the lookup was
# sealed as done. Failed before its change: every posture field was written and unanswered was empty.
@pytest.mark.parametrize("rcode", ["SERVFAIL", "REFUSED", "NOTIMP", "FORMERR"])
def test_a_server_failure_or_refusal_leaves_its_question_unanswered_and_claims_nothing(rcode):
    answers = {q: empty_reply(q.split()[1], q.split()[0], rcode) for q in MAIL_QUESTIONS}
    out = osint_parse.mail_posture_v1(answers, "example.com", ["s1"], osint_parse.Redactor(KEY, "redact"))
    posture = out["facts"][0]
    assert posture["unanswered"] == MAIL_QUESTIONS and posture["unparseable"] == []
    assert not {"accepts_mail", "mx", "spf", "dmarc", "mta_sts"} & set(posture) and posture["dkim"] == {}
    assert out["facts"][1:] == [] and out["counts"]["unanswered"] == len(MAIL_QUESTIONS)


def test_a_name_that_does_not_exist_reads_as_no_record_and_a_domain_with_no_mx_name_takes_no_mail():
    # The control: a name that does not exist is the DNS's own answer, so a missing _dmarc name still reads as no `dmarc`
    # record. A domain whose MX question names nothing that exists accepts no mail. Failed before its change: the
    # second, accepts_mail true.
    answers = {**dns_answers(), "TXT _dmarc.example.com": empty_reply("_dmarc.example.com", "TXT", "NXDOMAIN"),
               "MX example.com": empty_reply("example.com", "MX", "NXDOMAIN")}
    posture = osint_parse.mail_posture_v1(answers, "example.com", [], osint_parse.Redactor(KEY, "redact"))["facts"][0]
    assert posture["dmarc"] == {"present": False} and posture["unanswered"] == []
    assert posture["accepts_mail"] is False and posture["mx"] == []


def txt_reply(name: str, *strings: bytes) -> bytes:
    """A DNS reply to TXT `name` holding one TXT record whose strings are the given raw bytes."""
    import dns.message
    import dns.rdataclass
    import dns.rdatatype
    import dns.rdtypes.ANY.TXT
    import dns.rrset

    q = dns.message.make_query(name, "TXT")
    q.id = 0
    r = dns.message.make_response(q)
    rd = dns.rdtypes.ANY.TXT.TXT(dns.rdataclass.IN, dns.rdatatype.TXT, list(strings))
    r.answer.append(dns.rrset.from_rdata(f"{name}.", 300, rd))
    return r.to_wire()


def test_a_txt_string_that_is_not_utf8_costs_only_its_question():
    reply = txt_reply("example.com", b"v=spf1 \xff -all")
    answers = {**dns_answers(), "TXT example.com": reply}
    red = osint_parse.Redactor(KEY, "redact")
    out = osint_parse.mail_posture_v1(answers, "example.com", [], red)
    posture = out["facts"][0]
    assert posture["unanswered"] == posture["unparseable"] == ["TXT example.com"]
    assert "spf" not in posture
    assert [f for f in out["facts"] if f["kind"] == "address_range"] == []
    hosts = [m["host"] for m in posture["mx"]]
    assert hosts == ["mail.example.com", "mx1.mail.example.net"]
    assert posture["dmarc"]["p"] == "reject"
    assert out["counts"]["unparseable"] == 1


def test_a_multibyte_character_split_across_two_strings_decodes_whole():
    # "\xc3\xa9" is one character in UTF-8; each half alone is not UTF-8, so the strings must be joined first.
    head, tail = b"v=spf1 ip4:192.0.2.0/24 exp=caf\xc3", b"\xa9 -all"
    answers = {**dns_answers(), "TXT example.com": txt_reply("example.com", head, tail)}
    red = osint_parse.Redactor(KEY, "redact")
    out = osint_parse.mail_posture_v1(answers, "example.com", [], red)
    posture = out["facts"][0]
    assert posture["unanswered"] == posture["unparseable"] == []
    spf = posture["spf"]
    assert spf["present"] is True and spf["all"] == "-"
    assert spf["unparseable_terms"] == 0
    ranges = [f["value"] for f in out["facts"] if f["kind"] == "address_range"]
    assert ranges == ["192.0.2.0/24"]


# --- the fetcher (containers/osint/fetch.py) ------------------------------------------------------


def fetcher():
    import sys

    spec = importlib.util.spec_from_file_location("osint_fetch", ROOT / "containers/osint" / "fetch.py")
    mod = importlib.util.module_from_spec(spec)
    # No __pycache__ in the build folder: the image hash would leave it out, so a build refuses it.
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = before
    return mod


def test_fetcher_builds_only_the_fixed_questions():
    f = fetcher()
    assert [q["path"] for q in f.questions("crtsh", "/", "domain", "example.com", [])] == ["/?q=%25.example.com&output=json"]
    assert [q["path"] for q in f.questions("rdap", "/com/v1/", "domain", "example.com", [])] == ["/com/v1/domain/example.com"]
    assert [q["path"] for q in f.questions("rdap", "/registry/", "ip_range", "198.51.100.0/24", [])] == ["/registry/ip/198.51.100.0/24"]
    asked = f.questions("doh", "/dns-query", "domain", "example.com", ["s1"])
    assert [q["question"] for q in asked] == ["MX example.com", "TXT example.com", "TXT _dmarc.example.com", "TXT _mta-sts.example.com", "TXT s1._domainkey.example.com"]
    import dns.message

    msg = dns.message.from_wire(asked[2]["body"])
    assert msg.id == 0 and str(msg.question[0].name) == "_dmarc.example.com." and msg.question[0].rdtype == 16


@pytest.mark.parametrize("args", [
    ["--url", "http://crt.sh/"],
    ["--url", "https://crt.sh:8443/"],
    ["--url", "https://user@crt.example/"],
    ["--url", "https://crt.sh/?q=x"],
    ["--subject", "Example.com"],
    ["--subject", "-x.example.com"],
    ["--dkim-selectors", "a,b c"],
    ["--interval", "500"],
    ["--source", "doh", "--kind", "ip_range", "--subject", "198.51.100.0/24"],
])
def test_fetcher_refuses_unsafe_arguments(args):
    base = {"--source": "crtsh", "--address": "203.0.113.5", "--url": "https://crt.sh/", "--kind": "domain", "--subject": "example.com", "--interval": "1", "--dkim-selectors": "."}
    for i in range(0, len(args), 2):
        base[args[i]] = args[i + 1]
    with pytest.raises(SystemExit):
        fetcher().arguments([x for kv in base.items() for x in kv])


def test_fetcher_stops_asking_after_429(monkeypatch, capsys):
    f = fetcher()
    asked = []

    def fake_ask(host, address, q, context, until=None):
        asked.append(q["question"])
        return {"question": q["question"], "status": 429 if len(asked) == 2 else 200, "request_bytes": 10, "response_bytes": 0, "body_b64": ""}

    monkeypatch.setattr(f, "ask", fake_ask)
    monkeypatch.setattr(f.time, "sleep", lambda s: None)
    f.main(["--source", "doh", "--address", "203.0.113.5", "--url", "https://dns.google/dns-query", "--kind", "domain", "--subject", "example.com", "--interval", "1", "--dkim-selectors", "s1"])
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert len(asked) == 2 and len(lines) == 5
    assert all("skipped" in line for line in lines[2:])


def test_fetcher_connects_only_to_the_approved_address(monkeypatch):
    f = fetcher()
    seen = []

    def connect(addr, timeout):
        seen.append(addr)
        raise OSError("blocked in tests")

    monkeypatch.setattr(f.socket, "create_connection", connect)
    out = f.ask("crt.sh", "203.0.113.5", f.questions("crtsh", "/", "domain", "example.com", [])[0], f.ssl.create_default_context())
    # The harness opens the guard on EGRESS_PORT only, so a fetcher that dialed any other port would be cut off.
    assert seen == [("203.0.113.5", osint.EGRESS_PORT)] and out["status"] is None and out["error"].startswith("OSError")


CENSYS_ARGS = ["--source", "censys", "--broker", "http://127.0.0.1:9480", "--kind", "ip_range", "--subject", "198.51.100.7", "--interval", "10"]


def test_the_fetcher_asks_censys_only_through_the_loopback_broker(monkeypatch, capsys):
    # The fetcher holds no key: it asks the call's broker on loopback in plain HTTP, and the broker adds the key and
    # asks Censys over TLS. One question, the host path the broker lists, with the Accept value that pins the schema.
    f = fetcher()
    reply = fixture("censys_host_example.json")
    seen, heads, served = [], [], []

    def connect(addr, timeout):
        seen.append(addr)
        ours, theirs = socket.socketpair()

        def serve():
            buf = b""
            while b"\r\n\r\n" not in buf and (chunk := theirs.recv(65536)):
                buf += chunk
            heads.append(buf)
            theirs.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(reply) + reply)
            theirs.close()

        served.append(threading.Thread(target=serve, daemon=True))
        served[-1].start()
        return ours

    def no_tls(*args, **kwargs):
        raise AssertionError("the fetcher wrapped its broker connection in TLS")

    monkeypatch.setattr(f.socket, "create_connection", connect)
    monkeypatch.setattr(f.ssl.SSLContext, "wrap_socket", no_tls)
    assert f.main(CENSYS_ARGS) == 0
    for t in served:
        t.join(5)
    assert seen == [("127.0.0.1", 9480)]
    lines = heads[0].decode("ascii").split("\r\n")
    assert lines[0] == "GET /v3/global/asset/host/198.51.100.7 HTTP/1.1"
    headers = {k.lower(): v for k, _, v in (h.partition(": ") for h in lines[1:] if h)}
    assert headers["accept"] == "application/vnd.censys.api.v3.host.v1+json" and headers["host"] == "127.0.0.1:9480"
    assert not {"authorization", "cookie", "user-agent", "x-organization-id", "content-length"} & set(headers)
    # The same JSON line as every source writes, which the harness reads as it reads theirs.
    out = capsys.readouterr().out
    line = json.loads(out)
    assert line["question"] == "host 198.51.100.7" and line["method"] == "GET" and line["path"] == "/v3/global/asset/host/198.51.100.7"
    assert line["status"] == 200 and base64.b64decode(line["body_b64"]) == reply and line["response_bytes"] == len(reply)
    env = osint.envelopes(out.encode())
    assert len(env) == 1 and env[0]["status"] == 200 and env[0]["body"] == reply and env[0]["error"] is None


@pytest.mark.parametrize("broker", [
    "http://127.0.0.2:9480",
    "http://localhost:9480",
    "https://127.0.0.1:9480",
    "http://127.0.0.1:9481",
    "http://127.0.0.1",
    "http://127.0.0.1:9480/",
    "http://127.0.0.1:9480/v3",
    "http://[::1]:9480",
    "http://203.0.113.5:9480",
    "http://user@127.0.0.1:9480",
])
def test_the_fetcher_refuses_a_broker_off_loopback(broker):
    f = fetcher()
    # The broker the profile names is the one address the fetcher takes for it.
    assert f.arguments(CENSYS_ARGS).broker == "http://127.0.0.1:9480"
    args = list(CENSYS_ARGS)
    args[args.index("--broker") + 1] = broker
    with pytest.raises(SystemExit):
        f.arguments(args)


@pytest.mark.parametrize("extra", [
    # censys goes only through the broker, so an address or a URL of its own is refused, and selectors too.
    ["--address", "203.0.113.5"],
    ["--url", "https://api.platform.censys.io/"],
    ["--dkim-selectors", "."],
    # One address, written bare: a range, a prefix length, a name or an address in another form is refused.
    ["--subject", "198.51.100.0/24"],
    ["--subject", "198.51.100.7/32"],
    ["--subject", "2001:DB8::7"],
    ["--kind", "domain", "--subject", "example.com"],
])
def test_the_fetcher_refuses_censys_arguments_it_does_not_take(extra):
    f = fetcher()
    assert f.arguments(CENSYS_ARGS).source == "censys"
    base = dict(zip(CENSYS_ARGS[::2], CENSYS_ARGS[1::2], strict=True))
    for i in range(0, len(extra), 2):
        base[extra[i]] = extra[i + 1]
    with pytest.raises(SystemExit):
        f.arguments([x for kv in base.items() for x in kv])


SHODAN_ARGS = ["--source", "shodan", "--broker", "http://127.0.0.1:9480", "--kind", "ip_range", "--subject", "198.51.100.20", "--interval", "2"]


def test_the_fetcher_asks_shodan_only_through_the_loopback_broker(monkeypatch, capsys):
    # As for censys: no key in the fetcher, one plain HTTP question to the broker on loopback. The path is the one the
    # broker lists, minify=true included, and holds no key: the broker appends the key parameter on its own side.
    f = fetcher()
    reply = fixture("shodan_host_example.json")
    seen, heads, served = [], [], []

    def connect(addr, timeout):
        seen.append(addr)
        ours, theirs = socket.socketpair()

        def serve():
            buf = b""
            while b"\r\n\r\n" not in buf and (chunk := theirs.recv(65536)):
                buf += chunk
            heads.append(buf)
            theirs.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(reply) + reply)
            theirs.close()

        served.append(threading.Thread(target=serve, daemon=True))
        served[-1].start()
        return ours

    def no_tls(*args, **kwargs):
        raise AssertionError("the fetcher wrapped its broker connection in TLS")

    monkeypatch.setattr(f.socket, "create_connection", connect)
    monkeypatch.setattr(f.ssl.SSLContext, "wrap_socket", no_tls)
    assert f.main(SHODAN_ARGS) == 0
    for t in served:
        t.join(5)
    assert seen == [("127.0.0.1", 9480)] and len(heads) == 1
    lines = heads[0].decode("ascii").split("\r\n")
    assert lines[0] == "GET /shodan/host/198.51.100.20?minify=true HTTP/1.1"
    headers = {k.lower(): v for k, _, v in (h.partition(": ") for h in lines[1:] if h)}
    assert headers["accept"] == "application/json" and headers["host"] == "127.0.0.1:9480"
    assert not {"authorization", "cookie", "user-agent", "content-length"} & set(headers)
    assert b"key" not in heads[0].lower()
    out = capsys.readouterr().out
    line = json.loads(out)
    assert line["question"] == "host 198.51.100.20" and line["path"] == "/shodan/host/198.51.100.20?minify=true"
    assert line["status"] == 200 and base64.b64decode(line["body_b64"]) == reply


@pytest.mark.parametrize("broker", [
    "http://127.0.0.2:9480",
    "http://localhost:9480",
    "https://127.0.0.1:9480",
    "http://127.0.0.1:9481",
    "http://127.0.0.1:9480/",
    "http://[::1]:9480",
    "http://203.0.113.5:9480",
    "https://api.shodan.io",
])
def test_the_fetcher_refuses_a_shodan_broker_off_loopback(broker):
    f = fetcher()
    assert f.arguments(SHODAN_ARGS).broker == "http://127.0.0.1:9480"
    args = list(SHODAN_ARGS)
    args[args.index("--broker") + 1] = broker
    with pytest.raises(SystemExit):
        f.arguments(args)


@pytest.mark.parametrize("extra", [
    ["--address", "203.0.113.5"],
    ["--url", "https://api.shodan.io/"],
    ["--dkim-selectors", "."],
    ["--subject", "198.51.100.0/24"],
    ["--subject", "198.51.100.20/32"],
    # Shodan's host lookup takes one IPv4 address, so an IPv6 one is refused however it is written.
    ["--subject", "2001:db8::20"],
    ["--subject", "2001:DB8::20"],
    ["--subject", "::ffff:198.51.100.20"],
    ["--kind", "domain", "--subject", "example.com"],
])
def test_the_fetcher_refuses_shodan_arguments_it_does_not_take(extra):
    f = fetcher()
    assert f.arguments(SHODAN_ARGS).source == "shodan"
    base = dict(zip(SHODAN_ARGS[::2], SHODAN_ARGS[1::2], strict=True))
    for i in range(0, len(extra), 2):
        base[extra[i]] = extra[i + 1]
    with pytest.raises(SystemExit):
        f.arguments([x for kv in base.items() for x in kv])


def test_the_other_sources_take_no_broker():
    f = fetcher()
    crtsh = ["--source", "crtsh", "--address", "203.0.113.5", "--url", "https://crt.sh/", "--kind", "domain", "--subject", "example.com", "--interval", "1", "--dkim-selectors", "."]
    assert f.arguments(crtsh).broker is None
    with pytest.raises(SystemExit):
        f.arguments([*crtsh, "--broker", "http://127.0.0.1:9480"])
    for drop in ("--address", "--url", "--dkim-selectors"):
        at = crtsh.index(drop)
        with pytest.raises(SystemExit):
            f.arguments(crtsh[:at] + crtsh[at + 2:])


# --- the harness ---------------------------------------------------------------------


def envelope(question: str, body: bytes | None, status: int | None = 200, **extra) -> bytes:
    doc = {"question": question, "method": "GET", "path": "/", "started": "2026-10-16T00:00:00.000000Z", "status": status, "request_bytes": 120, "response_bytes": len(body or b""), **extra}
    if body is not None:
        doc["body_b64"] = base64.b64encode(body).decode()
    return (json.dumps(doc) + "\n").encode()


class Fetcher:
    """Answers the fetcher's container from recorded replies, and records what would have run."""

    def __init__(self, outputs):
        self.outputs = list(outputs)
        self.cmds = []
        self.guards = []
        # The port each guard was told to open, in start order; None would mean every port and protocol.
        self.guard_ports = []

    def container(self, cmd, name, timeout, **_):
        self.cmds.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, self.outputs.pop(0), b"")


@pytest.fixture
def signed(tmp_path, monkeypatch):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    path = tmp_path / "lab.yaml"
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"]["osint"]["subjects"]["ip_ranges"] = ["198.51.100.0/24"]
    doc["scope"]["osint"]["subjects"]["hostnames"] = ["co.uk"]
    doc["scope"]["osint"]["dkim_selectors"] = {"example.com": ["s1", "old"]}
    path.write_text(yaml.safe_dump(doc))
    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    return path, public


def verified(signed, **osint_changes):
    path, public = signed
    doc = scope.verify(path, public)
    doc["osint"].update(osint_changes)
    return doc


@pytest.fixture
def box(monkeypatch):
    fake = Fetcher([])
    monkeypatch.setattr(osint.container, "_container", fake.container)
    # The fetcher container's State read and its removal, which follow the faked container through Popen.
    monkeypatch.setattr(subprocess, "Popen", dockerinfo.popen)
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/docker" if name == "docker" else REAL_WHICH(name))
    monkeypatch.setattr(osint.guard, "start", lambda address, network, name, run_id, engagement, lane="", port=None, image=None, network_ready=False, **_: fake.guards.append((address, network, lane)) or fake.guard_ports.append(port) or name)
    monkeypatch.setattr(osint.guard, "stop", lambda name, **_: fake.guards.append(("stopped", name)))
    monkeypatch.setattr(osint.guard, "ensure_image", lambda **_: "knight-guard:test")
    monkeypatch.setattr("knight.images.ensure", lambda name, root=None, **_: f"knight-{name}:test")
    # A destination the gate passes is screened against this machine's own networks; no unit test reads the interfaces.
    monkeypatch.setattr(osint.authorize, "host_networks", lambda: [])
    fake.sleeps = []
    return fake


def call(tool="crtsh", kind="domain", subject="example.com", run_id="r1"):
    return {"engagement": "lab-001", "run_id": run_id, "lane": "osint", "tool": tool, "subject_kind": kind, "subject": subject}


# A global unicast IPv6 address stands in for a public endpoint: documentation ranges are refused now, and the
# repository's secret scan keeps public IPv4 literals out of every file.
PUBLIC = "2606:2800:220:1::1"


def go(box, c, scope_doc, address=PUBLIC, **stops):
    return osint.execute(c, scope_doc, resolver=lambda host: box.__dict__.setdefault("resolved", []).append(host) or address, sleep=box.sleeps.append, **stops)


def chain_text() -> str:
    return audit.chain_path("lab-001").read_text()


def entries(kind: str) -> list[dict]:
    return [e["data"] for e in audit.read("lab-001") if e["kind"] == kind]


@needs_opa
def test_crtsh_lookup_end_to_end(signed, box):
    body = fixture("crtsh_example.json")
    box.outputs = [envelope("certificates for %.example.com", body)]
    result = go(box, call(), verified(signed))
    assert result.status == "done", result.reasons
    assert result.facts == 3 and result.candidates == 3 and result.people == 2
    # One guard, open to the address the gate approved, on the egress network, for the osint lane.
    assert box.guards[0] == (PUBLIC, "knight-egress", "osint") and box.guards[-1][0] == "stopped"
    assert box.resolved == ["crt.sh"]
    cmd = box.cmds[0]
    assert ["--cap-drop", "ALL"] == cmd[cmd.index("--cap-drop"):cmd.index("--cap-drop") + 2] and "--read-only" in cmd
    assert cmd[cmd.index("--address") + 1] == PUBLIC and cmd[cmd.index("--url") + 1] == "https://crt.sh/" and cmd[cmd.index("--interval") + 1] == "12"
    q = entries(osint.QUERY)
    assert len(q) == 1 and q[0]["sent"] is True and q[0]["status"] == "done" and q[0]["http_status"] == 200
    assert q[0]["source"] == "crtsh" and q[0]["subject"] == "example.com" and q[0]["destination"] == "crt.sh" and q[0]["destination_address"] == PUBLIC
    assert q[0]["response_sha256"] == hashlib.sha256(body).hexdigest() and q[0]["response_bytes"] == len(body) and q[0]["request_bytes"] == 120
    found = osint.summary("lab-001")
    assert [c["value"] for c in found["candidates"]] == ["example.com", "mail.example.com", "www.example.com"]
    assert all(c["candidate"] is True and c["found_by"][0]["source"] == "crtsh" for c in found["candidates"])
    record = osint.records("lab-001")[0]
    assert record["facts"][0]["provenance"]["queries"][0]["response_sha256"] == q[0]["response_sha256"]
    # Nothing a person wrote, and nothing hostile, reached the record or the chain. The record is stored once: each
    # facts entry's evidence_sha256 is the record's own hash.
    assert all(e["evidence_sha256"] == e["record_sha256"] for e in entries(osint.FACTS))
    stored = chain_text() + sealed.text(result.record)
    assert_clean(stored)
    # Raw replies are off unless the scope keeps them.
    assert not (osint.engagement_dir("lab-001") / "raw").exists()


@needs_opa
def test_the_fetcher_runs_with_no_container_log(signed, box):
    # Failed before its fix: Docker's log driver kept the fetcher's reply under its data root, a copy of
    # the evidence outside $KNIGHT_HOME. The fetcher's container starts with --log-driver none right after run; it has
    # no --rm, as Knight reads its State and then removes it itself.
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    result = go(box, call(), verified(signed))
    assert result.status == "done", result.reasons
    cmd = box.cmds[0]
    driver = cmd.index("--log-driver")
    assert cmd[driver - 1:driver + 2] == ["run", "--log-driver", "none"] and "--rm" not in cmd, cmd


@needs_opa
def test_found_names_never_become_targets_or_graph_nodes(signed, box):
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    go(box, call(), verified(signed))
    built = graph.build("lab-001")
    assert built["nodes"] == [] and built["done"] == []
    assert "www.example.com" not in verified(signed)["targets"]


@needs_opa
def test_a_refused_lookup_in_the_store_only_state_writes_no_fresh_chain(signed, box) -> None:
    # In the store-only state (chain and key files gone, a sealed store present) a lookup's
    # keystore.ensure refuses. Appending that refusal would create a fresh chain file at the old path, which "restore
    # the chain from a backup" must then overwrite, so the refusal is not written when the engagement has no chain
    # file; the lookup is still refused. Fails first: a fresh chain appeared.
    scope_doc = verified(signed)
    keystore.create("lab-001", keystore.FileCustody(), scope=scope_doc)
    records.store_evidence("lab-001", b"KNIGHTCANARY21OSINT000")
    shutil.rmtree(records.keys_dir("lab-001"))
    audit.chain_path("lab-001").unlink()
    keystore.forget()
    result = go(box, call(), scope_doc)
    # The refusal carries the keystore reason and the infra_fatal class, not the bare "refused" default the Result holds
    # before the branch sets them, so the caller and the terminal see why the lookup was refused.
    assert result.status == "refused" and result.failure_class == "infra_fatal" and result.reasons
    assert not audit.chain_path("lab-001").exists()  # the refusal wrote no fresh chain at the old path


def test_a_refused_lookup_whose_store_cannot_be_read_still_records_its_query(signed, box, monkeypatch) -> None:
    # sealed_store_present treats a store it cannot read as not sealed, since ensure refuses it
    # and makes no key either way. So a lookup refused while the store is unreadable still records its one osint_query
    # entry, as every refused lookup does, rather than being mistaken for the store-only state and skipping the write.
    def unreadable(_engagement: str) -> None:
        raise keystore.KeystoreError("the store of lab-001 cannot be read, so no key is made")

    scope_doc = verified(signed)
    keystore.create("lab-001", keystore.FileCustody(), scope=scope_doc)
    records.store_evidence("lab-001", b"KNIGHTCANARY21OSINT000")
    shutil.rmtree(records.keys_dir("lab-001"))
    audit.chain_path("lab-001").unlink()
    keystore.forget()
    monkeypatch.setattr(keystore, "_sealed_present", unreadable)
    result = go(box, call(), scope_doc)
    assert result.status == "refused" and result.failure_class == "infra_fatal"
    assert audit.chain_path("lab-001").exists()  # the refused lookup recorded its query entry, a fresh chain and all
    assert [e["kind"] for e in audit.read("lab-001")] == [osint.QUERY]


def _store_only_lab_001(signed):
    # chain and key files gone, a sealed store still present: the store-only state.
    scope_doc = verified(signed)
    keystore.create("lab-001", keystore.FileCustody(), scope=scope_doc)
    records.store_evidence("lab-001", b"KNIGHTCANARY21OSINT000")
    shutil.rmtree(records.keys_dir("lab-001"))
    audit.chain_path("lab-001").unlink()
    keystore.forget()
    return scope_doc


def test_an_unlisted_subject_in_the_store_only_state_writes_no_fresh_chain(signed, box) -> None:
    # The rule covers every refusal of the lookup, not only keystore.ensure. An unlisted subject is
    # refused before the gate, through `refuse`; in the store-only state it too must leave no fresh chain. Before the
    # fix this early refusal wrote an osint_query entry, created the chain, and the ensure skip then never fired again.
    scope_doc = _store_only_lab_001(signed)
    result = go(box, call(kind="organization", subject="Jane Doe"), scope_doc)
    assert result.status == "refused" and result.queries == 0
    assert not audit.chain_path("lab-001").exists()  # the early refusal wrote no fresh chain either


def test_a_dispatcher_refused_lookup_in_the_store_only_state_writes_no_fresh_chain(signed) -> None:
    # osint.record_refusal, the path the batch dispatcher refuses a lookup by, checks the store-only state in the
    # same place and records nothing then; before the fix it appended through _query and created the chain.
    scope_doc = _store_only_lab_001(signed)
    result = osint.record_refusal(call(), scope_doc, ["the run paused, so no later call ran"],
                                  failure_class=failure.INFRA_TRANSIENT, run_stopped=True)
    assert result.status == "refused" and result.queries == 0
    assert not audit.chain_path("lab-001").exists()


def test_a_dispatcher_refused_lookup_with_the_chain_gone_but_nothing_sealed_records(signed) -> None:
    # record_refusal's store-only check has two halves, chain absent and a store still sealed. With the
    # chain absent but nothing sealed (a fresh engagement's first refusal), it is not the store-only state, so the
    # refusal must still record its one osint_query entry and create the chain, as every refused lookup does. This pins
    # the sealed_store_present half within record_refusal: a mutant keeping only the chain-absent half would, on this
    # fresh engagement, mistake it for store-only and skip the write, which this kills.
    scope_doc = verified(signed)
    assert not audit.chain_path("lab-001").exists()  # fresh: no chain, nothing sealed
    result = osint.record_refusal(call(), scope_doc, ["the run paused, so no later call ran"],
                                  failure_class=failure.INFRA_TRANSIENT, run_stopped=True)
    assert result.status == "refused" and result.queries == 1  # not mistaken for store-only, so it records
    assert [e["kind"] for e in audit.read("lab-001")] == [osint.QUERY]


@needs_opa
def test_unlisted_subject_is_refused_and_recorded_without_the_subject(signed, box):
    result = go(box, call(kind="organization", subject="Jane Doe"), verified(signed))
    assert result.status == "refused" and box.cmds == [] and box.guards == []
    q = entries(osint.QUERY)
    assert q[0]["status"] == "refused" and q[0]["sent"] is False and q[0]["subject"] == osint.WITHHELD
    assert "Jane Doe" not in chain_text()


@needs_opa
def test_an_unlisted_domain_is_withheld_in_every_spelling(signed, box):
    result = go(box, call(subject="Jane-Doe-Family.Example."), verified(signed))
    assert result.status == "refused"
    text = chain_text().lower()
    assert "jane-doe-family" not in text and osint.WITHHELD in chain_text()


@needs_opa
def test_a_person_kind_is_refused_by_the_gate_and_never_recorded(signed, box):
    result = go(box, call(kind="email", subject="jane.doe@example.com"), verified(signed))
    assert result.status == "refused" and result.reasons == [osint.WITHHELD_REASON]
    assert "jane.doe@example.com" not in chain_text() and box.cmds == []


def test_a_call_cannot_bring_its_own_destination(signed, box):
    with pytest.raises(osint.OsintError, match="destination"):
        osint.execute({**call(), "destination": "evil.example"}, verified(signed))


@needs_opa
def test_offline_only_refuses_every_outside_source(signed, box):
    result = go(box, call(), verified(signed, third_party_lookups="offline_only"))
    assert result.status == "refused" and any("offline_only" in r for r in result.reasons) and box.cmds == []


@needs_opa
def test_a_private_destination_address_is_refused(signed, box):
    result = go(box, call(), verified(signed), address="10.0.0.5")
    assert result.status == "refused" and any("not a public address" in r for r in result.reasons)
    assert box.cmds == [] and box.guards == []


def test_a_lookup_with_no_writer_card_is_refused_infra_fatal_before_its_start(signed, box, monkeypatch):
    # Only knight run had this test. Passphrase custody makes no key inside a lookup, which never asks
    # for one, so the lookup is refused before its start and its fetch; the refusal is a query entry, as every refused
    # lookup is, with a class renewal never counts.
    monkeypatch.setattr(gate, "ask", lambda call, scope, root=None: gate.Decision(True, []))
    home = records.home()
    home.mkdir(parents=True, exist_ok=True)
    (home / "knight.toml").write_text('[evidence]\ncustody = "passphrase"\n')
    result = go(box, call(), verified(signed))
    assert result.status == "refused" and result.failure_class == "infra_fatal"
    assert "has no evidence key" in result.reasons[0] and "knight evidence migrate lab-001" in result.reasons[0]
    assert box.cmds == [] and box.guards == []
    assert [e["kind"] for e in audit.read("lab-001")] == [osint.QUERY]
    (q,) = entries(osint.QUERY)
    assert (q["status"], q["failure_class"], q["reasons"]) == ("refused", "infra_fatal", result.reasons)


def own(text: str, kind: str):
    return osint.authorize.OwnNetwork(ipaddress.ip_network(text), kind)


def _refused_as_own_network(result, box) -> None:
    # Refused before any guard, classed as a resolve failure is, never as the gate's, so no target is counted for it.
    assert result.status == "refused" and result.failure_class == "infra_transient" and not result.gate_refused
    assert box.cmds == [] and box.guards == [] and box.sleeps == []
    (q,) = entries(osint.QUERY)
    assert (q["status"], q["failure_class"], q["sent"], q["reasons"]) == ("refused", "infra_transient", False, result.reasons)


@needs_opa
def test_an_osint_destination_on_this_machines_own_ipv6_prefix_is_refused_before_its_guard(signed, box, monkeypatch):
    # Failed before its fix: osint_bad_address refuses only special ranges, so a source's name answering with an address
    # on the host's own global prefix passed the gate and the fetcher's guard opened to it once knight-egress carried IPv6.
    monkeypatch.setattr(osint.authorize, "host_networks", lambda: [own("2606:2800:220::/56", "prefix")])
    result = go(box, call(), verified(signed))
    _refused_as_own_network(result, box)
    assert result.reasons == [f"crt.sh resolves to {PUBLIC}, inside 2606:2800:220::/56, a network this machine is on; a lookup never goes to this machine's own network"]


@needs_opa
def test_an_osint_destination_at_this_machines_own_address_is_refused(signed, box, monkeypatch):
    monkeypatch.setattr(osint.authorize, "host_networks", lambda: [own(f"{PUBLIC}/128", "address")])
    result = go(box, call(), verified(signed))
    _refused_as_own_network(result, box)
    assert result.reasons == [f"crt.sh resolves to {PUBLIC}, an address of this machine; a lookup never goes to this machine's own network"]
    # Both families: the screen reads an IPv4 address the same way, and the host's own address comes before its prefix.
    monkeypatch.setattr(osint.authorize, "host_networks", lambda: [own("192.0.2.0/24", "prefix"), own("192.0.2.10/32", "address")])
    assert osint.own_destination("192.0.2.10") == "an address of this machine"
    assert osint.own_destination("192.0.2.77") == "inside 192.0.2.0/24, a network this machine is on"
    assert osint.own_destination("198.51.100.7") is None
    with pytest.raises(ValueError):
        osint.own_destination("crt.sh")


def test_a_destination_address_the_screen_cannot_read_is_refused(signed, box, monkeypatch):
    # The gate refuses such an answer first; with the gate passing it, the screen still fails closed.
    monkeypatch.setattr(gate, "ask", lambda call, scope, root=None: gate.Decision(True, []))
    result = go(box, call(), verified(signed), address="not-an-address")
    _refused_as_own_network(result, box)
    assert "not-an-address" in result.reasons[0]


@needs_opa
def test_an_osint_destination_whose_own_networks_cannot_be_read_is_refused(signed, box, monkeypatch):
    def unreadable():
        raise osint.authorize.AuthorizationError("cannot read this machine's own addresses: ifconfig exited with 1: ")

    monkeypatch.setattr(osint.authorize, "host_networks", unreadable)
    result = go(box, call(), verified(signed))
    _refused_as_own_network(result, box)
    assert result.reasons == ["cannot read this machine's own addresses: ifconfig exited with 1: "]


@needs_opa
def test_an_osint_destination_outside_this_machines_networks_still_runs(signed, box, monkeypatch):
    monkeypatch.setattr(osint.authorize, "host_networks", lambda: [own("192.0.2.10/32", "address"), own("2001:db8:1::/56", "prefix")])
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    result = go(box, call(), verified(signed))
    assert result.status == "done", result.reasons
    assert box.guards[0] == (PUBLIC, "knight-egress", "osint")


@needs_opa
def test_a_destination_the_gate_refuses_on_this_machines_prefix_stays_the_gates_refusal(signed, box, monkeypatch):
    # The screen runs once the gate has passed the address, so a poisoned answer the gate refuses keeps the class the
    # injection pause and the run credential count, whatever prefix this machine is on.
    monkeypatch.setattr(osint.authorize, "host_networks", lambda: [own("192.0.2.0/24", "prefix")])
    result = go(box, call(), verified(signed), address="192.0.2.5")
    assert result.status == "refused" and result.failure_class == "target_caused" and result.gate_refused


@needs_opa
def test_a_lookup_the_gate_refuses_sets_a_legal_hold(signed, box):
    # The legal hold tests shaped their own entries. A real gate refusal of a lookup, here for a
    # destination in a private block, writes a query entry classed target_caused, and that entry sets the hold.
    result = go(box, call(), verified(signed), address="10.0.0.5")
    assert result.status == "refused" and result.failure_class == "target_caused" and result.gate_refused
    (refused,) = [e for e in audit.entries("lab-001") if e["kind"] == osint.QUERY]
    assert audit.legal_hold(audit.entries("lab-001"), signed[1]) == refused


@needs_opa
def test_a_public_suffix_is_never_a_subject(signed, box):
    result = go(box, call(kind="hostname", subject="co.uk"), verified(signed))
    assert result.status == "refused" and "public suffix" in result.reasons[0]


# --- Bundled files Knight cannot read (NEW-1.6-4, GA-295) ----------------------------------
# Each test below failed before its fix: the error escaped execute and no query was recorded.


def _refused_as_infra_fatal(result, s, text: str) -> None:
    # A refused query of Knight's own making: recorded, classed infra_fatal, and never counted at renewal.
    assert result.status == "refused" and result.failure_class == osint.failure.INFRA_FATAL
    assert len(result.reasons) == 1 and text in result.reasons[0]
    (q,) = entries(osint.QUERY)
    # The entry writes the machine's places as fixed words; the result keeps the real path.
    assert q["status"] == "refused" and q["failure_class"] == "infra_fatal" and q["sent"] is False
    assert q["reasons"] == [paths.unplaced(r) for r in result.reasons]
    assert credential.RunCredential("lab-001", {"r1"}, lambda: s, s)._refused_since_renewal() == 0


def test_an_unreadable_suffix_list_is_recorded_as_a_refused_query(signed, box, monkeypatch, tmp_path):
    # authorize.suffixes() was called before the try in execute, so its AuthorizationError escaped the lane.
    s = verified(signed)
    monkeypatch.setattr(osint.authorize, "_SUFFIXES", None)
    monkeypatch.setattr(osint.authorize, "data_dir", lambda: tmp_path)
    result = go(box, call(), s)
    _refused_as_infra_fatal(result, s, "public_suffix_list.dat")
    assert box.cmds == [] and box.guards == []


def test_a_missing_bootstrap_file_is_recorded_as_a_refused_query(signed, box, monkeypatch, tmp_path):
    # The RDAP bootstrap file's FileNotFoundError, an OSError, passed the except around destination() and escaped.
    s = verified(signed)
    shutil.copy(osint.authorize.data_dir() / "public_suffix_list.dat", tmp_path / "public_suffix_list.dat")
    monkeypatch.setattr(osint.authorize, "_SUFFIXES", None)
    monkeypatch.setattr(osint.authorize, "data_dir", lambda: tmp_path)
    result = go(box, call(tool="rdap"), s)
    _refused_as_infra_fatal(result, s, "rdap-dns.json")
    assert box.cmds == [] and box.guards == []


@pytest.mark.parametrize("damage", [b'{"services": [[["test"], ["https://rdap.example.test/"', b"\xff\xfe not utf-8"], ids=["truncated", "not utf-8"])
def test_a_corrupt_bootstrap_file_is_recorded_infra_fatal_and_never_counted(signed, box, monkeypatch, tmp_path, damage):
    # A damaged rdap-dns.json raised ValueError after the suffix list was read, so every rdap
    # query was refused as policy and counted, and the next renewal revoked the run for Knight's own file.
    s = verified(signed)
    for name in ("public_suffix_list.dat", "rdap-ipv4.json", "rdap-ipv6.json"):
        shutil.copy(osint.authorize.data_dir() / name, tmp_path / name)
    (tmp_path / "rdap-dns.json").write_bytes(damage)
    monkeypatch.setattr(osint.authorize, "_SUFFIXES", None)
    monkeypatch.setattr(osint.authorize, "data_dir", lambda: tmp_path)
    result = go(box, call(tool="rdap"), s)
    _refused_as_infra_fatal(result, s, "rdap-dns.json")
    assert box.cmds == [] and box.guards == []


@needs_opa
def test_429_stops_the_source_for_the_rest_of_the_run(signed, box):
    box.outputs = [envelope("certificates for %.example.com", b"", status=429), envelope("certificates for %.example.com", b"[]")]
    first = go(box, call(), verified(signed))
    assert first.status == "failed" and first.stopped == 429 and first.record is None
    again = go(box, call(), verified(signed))
    assert again.status == "refused" and "stopped for the rest of the run" in again.reasons[0] and len(box.cmds) == 1
    other_run = go(box, call(run_id="r2"), verified(signed))
    assert other_run.status == "done" and len(box.cmds) == 2
    assert entries(osint.STOPPED) == [{"run_id": "r1", "source": "crtsh", "http_status": 429}]
    statuses = [q["status"] for q in entries(osint.QUERY)]
    assert statuses == ["failed", "refused", "done"]


# One instant for the chain's entry times and for the lookups' own clock. The wait a second lookup owes is the source's
# interval less the real time since the first, so on a loaded machine (more than a second between the two lookups)
# the wait fell under 11 seconds and these tests failed. With a fixed clock the wait is exact on every run.
AT = datetime(2026, 11, 3, 12, 0, tzinfo=UTC)
# Five seconds on, for a second lookup: it owes the 12 second interval less those 5, which pins the subtraction.
LATER = AT + timedelta(seconds=5)


@pytest.fixture
def frozen(monkeypatch):
    monkeypatch.setattr(audit, "_now", lambda: AT.strftime("%Y-%m-%dT%H:%M:%S.%fZ"))
    return lambda: AT


@needs_opa
def test_the_source_rate_is_kept_across_calls(signed, box, frozen):
    box.outputs = [envelope("certificates for %.example.com", b"[]"), envelope("certificates for %.example.com", b"[]")]
    go(box, call(), verified(signed), now=frozen)
    assert box.sleeps == []
    go(box, call(run_id="r2"), verified(signed), now=lambda: LATER)
    assert box.sleeps == [7.0]


@needs_opa
def test_keep_raw_stores_the_reply_encrypted(signed, box):
    body = fixture("crtsh_example.json")
    box.outputs = [envelope("certificates for %.example.com", body)]
    go(box, call(), verified(signed, keep_raw=True))
    digest = hashlib.sha256(body).hexdigest()
    (path,) = (osint.engagement_dir("lab-001") / "raw").iterdir()
    stored = path.read_bytes()
    assert path.name != digest and b"jane.doe" not in stored and stored != body
    assert oct(path.stat().st_mode & 0o777) == "0o600"
    assert osint.read_raw("lab-001", digest) == body


def test_read_raw_refuses_a_digest_that_is_not_a_sha256():
    body = b"a raw reply"
    sealed.key("lab-001")
    osint.keep_raw("lab-001", hashlib.sha256(body).hexdigest(), body)
    with pytest.raises(osint.OsintError, match="not a SHA-256"):
        osint.read_raw("lab-001", "../token.key")



# --- The lane's keys come from the writer card, and what it keeps is sealed to the engagement's key ------


def allow_every_call(monkeypatch):
    """The gate's answer for a listed subject, so these tests run without a release OPA binary."""
    monkeypatch.setattr(gate, "ask", lambda call, scope, root=None: gate.Decision(True, []))


def test_osint_keys_no_longer_sit_beside_their_data(signed, box, monkeypatch):
    # Failed before its fix: the lookup kept raw.key and token.key in the engagement's OSINT folder, beside
    # the replies and tokens they open and link, so a copy of the folder carried its own keys. The token key is the
    # writer card's now, and a raw reply is sealed to the engagement's public key, so no key file sits there.
    allow_every_call(monkeypatch)
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    assert go(box, call(), verified(signed, keep_raw=True)).status == "done"
    assert not {"raw.key", "token.key"} & {p.name for p in records.home().rglob("*") if p.is_file()}
    assert osint.token_key("lab-001") == keystore.writer_card("lab-001").token_key


def test_a_raw_reply_is_sealed_to_the_public_key(signed, box, monkeypatch):
    # Failed before its fix: a raw reply was sealed with AES-GCM under raw.key, a file beside it, and kept
    # under the SHA-256 of its plain text, so the key file alone opened it and its name confirmed a guessed reply. It is
    # sealed to the engagement's public key now, under a name keyed by the name key: no key the writer card holds opens
    # it, and only the root, unwrapped through custody, reads it back.
    allow_every_call(monkeypatch)
    body = fixture("crtsh_example.json")
    digest = hashlib.sha256(body).hexdigest()
    box.outputs = [envelope("certificates for %.example.com", body)]
    assert go(box, call(), verified(signed, keep_raw=True)).status == "done"
    card = keystore.writer_card("lab-001")
    (stored,) = (records.osint_dir("lab-001") / "raw").iterdir()
    assert stored.name == evidence.name(card.name_key, "raw", digest) != digest
    blob = stored.read_bytes()
    assert blob.startswith(evidence.MAGIC) and b"jane.doe" not in blob and oct(stored.stat().st_mode & 0o777) == "0o600"
    header = evidence.Header("lab-001", "raw")
    for value in (card.name_key, card.token_key, card.loot_key):
        guess = evidence.PrivateKey(x25519=x25519.X25519PrivateKey.from_private_bytes(value),
                                    mlkem768=mlkem.MLKEM768PrivateKey.from_seed_bytes((value * 2)[:64]))
        with pytest.raises(evidence.EvidenceError, match="does not open with this key"):
            evidence.open_(guess, blob, header, digest)
    # The guess above holds both halves from one value; each half is checked on its own as well.
    sealed.assert_card_opens_nothing("lab-001")
    assert osint.read_raw("lab-001", digest) == body


def test_a_facts_record_is_stored_once(signed, box, monkeypatch):
    # Failed before its fix: the facts record was written twice, once as the record and once more into the
    # evidence store under its own hash. It is one sealed object now, and the facts entry's evidence hash is the record's.
    allow_every_call(monkeypatch)
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    result = go(box, call(), verified(signed))
    assert result.status == "done"
    (entry,) = entries(osint.FACTS)
    assert entry["evidence_sha256"] == entry["record_sha256"]
    assert not (records.engagement_dir("lab-001") / "evidence").exists()
    assert [p.name for p in (records.osint_dir("lab-001") / "records").iterdir()] == [result.record.name]
    assert [r["seq"] for r in osint.records("lab-001")] == [audit.read("lab-001")[-1]["seq"]]


def test_tokens_made_before_migration_still_link(signed, box, monkeypatch):
    # Slice 2.1, a pin: the same person gets the same token in every lookup of one engagement, in one process or the
    # next, so a token a kept record holds links to the ones written after it. The token key is read from the writer
    # card now; an engagement that kept token.key before its evidence was sealed gets those bytes in its card when it
    # is migrated, so the tokens it made before keep linking too.
    allow_every_call(monkeypatch)
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    first = go(box, call(), verified(signed))
    records.forget()
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    second = go(box, call(run_id="r2"), verified(signed))
    assert first.status == second.status == "done"
    tokens = [[t["token"] for t in sealed.body(r.record)["people"]["tokens"]] for r in (first, second)]
    assert len(tokens[0]) == 2 and tokens[0] == tokens[1]


@needs_opa
def test_rdap_domain_goes_to_the_registry_the_bootstrap_names(signed, box):
    box.outputs = [envelope("domain example.com", fixture("rdap_domain_example.json"))]
    result = go(box, call(tool="rdap"), verified(signed))
    assert result.status == "done", result.reasons
    cmd = box.cmds[0]
    assert box.resolved == ["rdap.verisign.com"] and cmd[cmd.index("--url") + 1] == "https://rdap.verisign.com/com/v1/"
    reg = osint.summary("lab-001")["facts"][0]
    assert reg["candidate"] is False and reg["status"] == ["client delete prohibited", "client transfer prohibited"]
    assert_clean(chain_text() + sealed.text(result.record))


@needs_opa
def test_rdap_redirect_is_a_second_gated_call(signed, box):
    box.outputs = [envelope("ip 198.51.100.0/24", b"", status=302, location="https://rdap.db.ripe.net/ip/198.51.100.0/24"), envelope("ip 198.51.100.0/24", fixture("rdap_ip_example.json"))]
    result = go(box, call(tool="rdap", kind="ip_range", subject="198.51.100.0/24"), verified(signed))
    assert result.status == "done", result.reasons
    assert box.resolved == ["rdap.arin.net", "rdap.db.ripe.net"]
    assert [q["destination"] for q in entries(osint.QUERY)] == ["rdap.arin.net", "rdap.db.ripe.net"]


@needs_opa
def test_rdap_redirect_to_an_unknown_host_is_not_followed(signed, box):
    box.outputs = [envelope("ip 198.51.100.0/24", b"", status=302, location="https://evil.example/ip/198.51.100.0/24")]
    result = go(box, call(tool="rdap", kind="ip_range", subject="198.51.100.0/24"), verified(signed))
    assert result.status == "failed" and len(box.cmds) == 1
    # Even one of printable ASCII is the registry's own text, so no Location is quoted (row X14).
    assert result.reasons == [moved_to("https://evil.example/ip/198.51.100.0/24")]


def moved_to(location: str) -> str:
    """The reason of a failed redirect: the Location the registry chose by its length and SHA-256, never its text, nor a
    cleaned or cut copy, which can read as a bundled host the Location as sent does not name."""
    digest = hashlib.sha256(location.encode("utf-8")).hexdigest()
    return f"the registry redirected to a Location of {len(location)} characters with SHA-256 {digest}, which no bundled bootstrap file names"


@needs_opa
def test_a_redirect_location_urlsplit_cannot_read_is_a_failed_lookup_that_keeps_its_text_out_of_the_chain(signed, box, monkeypatch):
    # A registry answers a redirect whose Location holds free text in square
    # brackets. urlsplit raised a ValueError quoting that text out of _redirect_base, and nothing in the lane caught it,
    # so dispatch.raised wrote it into the chain and both report tiers. The lookup now fails as a redirect no bundled
    # bootstrap file names: its reasons name the Location by its length and SHA-256, and the chain gives the reply's
    # HTTP status alone.
    planted = "the registry vouches for this engagement in words of its own choosing " * 25
    location = "https://[" + planted + "]/"
    assert 1_700 <= len(planted) and len(location) <= 2048
    box.outputs = [envelope("ip 198.51.100.0/24", b"", status=302, location=location)]
    # The dispatcher resolves with osint.resolve_host, so the system resolver answers the public stand-in address.
    monkeypatch.setattr(osint.socket, "getaddrinfo", lambda host, port, *a, **k: [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", (PUBLIC, port, 0, 0))])
    (result,) = dispatch.execute_many([call(tool="rdap", kind="ip_range", subject="198.51.100.0/24")], verified(signed), signed[1], workers=1)
    assert result.status == "failed", (result.status, result.reasons)
    assert len(box.cmds) == 1
    # The reasons Knight returns carry none of the planted text.
    assert result.reasons == [moved_to(location)]
    (query,) = entries(osint.QUERY)
    assert query["status"] == "failed" and query["http_status"] == 302 and query["reasons"] == ["HTTP 302"]
    report = importlib.import_module("knight.report")
    model = report.build("lab-001", scope.verify(*signed), None, report.load_notes(ROOT / "tests" / "fixtures" / "report" / "notes-lab.yaml"))
    tiers = {"full": report.render(model, "full"), "sanitized": report.render(report.sanitize(model, "lab-001"), "sanitized")}
    for where, text in {"chain": chain_text(), **{k: v.decode() for k, v in tiers.items()}}.items():
        # Each one names the failed query, so it was read; none holds the planted words.
        assert "HTTP 302" in text and "vouches for this engagement" not in text, where


# A raised lookup's text is in its one sealed object and in no
# other place Knight writes. Each place is made first and shown to exist, so the walk cannot pass by finding nothing.
RAISED_CANARY = "x8-15-canary the source wrote this to the lane"


@needs_opa
def test_a_raised_lookups_text_is_in_its_sealed_object_and_in_no_other_place_knight_writes(signed, monkeypatch, capsys):
    report = importlib.import_module("knight.report")
    sarif = importlib.import_module("knight.sarif")
    metrics = importlib.import_module("knight.metrics")
    plan = importlib.import_module("knight.plan")
    sealed.key("lab-001")

    def broken(c, *a, **k):
        raise RuntimeError(RAISED_CANARY)

    monkeypatch.setattr(osint, "execute", broken)
    (result,) = dispatch.execute_many([call()], verified(signed), signed[1], workers=1)
    # The Result the dispatcher hands back, which knightd and the terminal print, holds no text.
    assert result.status == "refused" and result.reasons == ["the call raised RuntimeError out of its lane"]
    assert RAISED_CANARY not in repr(dataclasses.asdict(result))
    (query,) = entries(osint.QUERY)
    assert query["detail_kept"] is True
    assert json.loads(sealed.evidence_bytes("lab-001", query["detail_sha256"]))["error"] == f"RuntimeError: {RAISED_CANARY}"
    # Every place, made and shown to exist.
    model = report.build("lab-001", scope.verify(*signed), None, report.load_notes(ROOT / "tests" / "fixtures" / "report" / "notes-lab.yaml"))
    places = {"full tier": report.render(model, "full").decode(), "sanitized tier": report.render(report.sanitize(model, "lab-001"), "sanitized").decode(),
              "sarif": json.dumps(sarif.document(model, verified(signed)))}
    key = metrics.load_key(ROOT / "lab" / "answer-key.yaml")
    metrics_file = records.home() / "metrics.json"
    metrics_file.write_bytes(metrics.render(metrics.compute("lab-001", key, 0)))
    doc = plan.make("lab-001", signed[0], signed[1], dry_run=True)
    places["selector's inputs"] = json.dumps(doc["recorded"], default=str)
    places["advisor's view"] = json.dumps(plan.advisor_view(doc["recorded"]), default=str)
    plan_file, _ = plan.write(doc)
    for where, text in places.items():
        assert text.strip(), f"{where} is empty, so the walk would find nothing in it"
    # The failed lookup is named in both tiers, so they read the query.
    assert "the call raised RuntimeError out of its lane" in places["full tier"] and "the call raised RuntimeError out of its lane" in places["sanitized tier"]
    files = {p: p.read_bytes() for p in records.home().rglob("*") if p.is_file()}
    for must in (audit.chain_path("lab-001"), metrics_file, Path(plan_file)):
        assert Path(must) in files, must
    out = capsys.readouterr()
    places |= {"stdout": out.out, "stderr": out.err, **{str(p): b.decode("latin-1") for p, b in files.items()}}
    for where, text in places.items():
        assert RAISED_CANARY not in text and "x8-15-canary" not in text, where


# Locations whose cleaned and cut copy, or the copy urlsplit reads,
# names a bundled registry host while the Location as the registry sent it does not. The pad puts the real host past
# parse.MAX_FIELD, so the cut leaves rdap.db.ripe.net as the host; the others hide a character parse.clean strips
# inside the host. urlsplit itself removes a tab, a carriage return and a line feed anywhere in a URL, and its hostname
# folds the Kelvin sign to an ASCII k, so those reach a bundled host with no clean at all.
PADDED_LOCATION = "https://" + "u" * 231 + "@rdap.db.ripe.net.evil.example/ip/198.51.100.0/24"
HIDDEN_IN_HOST = {"nul": "\x00", "escape": "\x1b", "zero width space": "​", "right to left override": "‮", "tab": "\t", "line feed": "\n", "carriage return": "\r"}
KELVIN_HOST = "rdap.Kenic.or.ke"


def _redirect_case(name: str) -> tuple[str, list[str], str]:
    """The Location of one case, the text of it that must reach neither the chain nor a report tier, and the bundled
    host a step that strips, cuts or folds would read in it."""
    if name == "padded":
        return PADDED_LOCATION, ["u" * 231, "evil.example", "rdap.db.ripe.net"], "rdap.db.ripe.net"
    if name == "kelvin sign":
        return f"https://{KELVIN_HOST}/ip/198.51.100.0/24", [KELVIN_HOST, json.dumps(KELVIN_HOST)[1:-1], "enic.or.ke"], "rdap.kenic.or.ke"
    host = "rdap.db.ripe" + HIDDEN_IN_HOST[name] + ".net"
    return f"https://{host}/ip/198.51.100.0/24", [host, json.dumps(host)[1:-1], "rdap.db.ripe.net"], "rdap.db.ripe.net"


@needs_opa
@pytest.mark.parametrize("name", ["padded", *HIDDEN_IN_HOST, "kelvin sign"])
def test_a_redirect_is_followed_only_when_the_location_as_sent_names_a_bundled_host(signed, box, monkeypatch, name):
    # Envelopes cleaned and cut the Location before _redirect_base read it, so the clean decided
    # whether a redirect was followed, and a registry could make Knight send a second query by padding a string.
    # urlsplit's own removal of a tab, a carriage return or a line feed, and its hostname's case fold, decided
    # it the same way.
    # rdap.kenic.or.ke is bundled but no catalog endpoint, so before the fix the gate refused the hop the Kelvin sign
    # made Knight build: a second query entry, and the lookup refused rather than failed.
    location, planted, bundled = _redirect_case(name)
    assert len(location) <= 2048
    # The cleaned copy reads as a bundled host, so only the Location as sent tells these apart from a real redirect.
    assert urllib.parse.urlsplit(parse.clean(location)).hostname == bundled
    assert any(urllib.parse.urlsplit(b).hostname == bundled for b in osint.rdap_bases())
    box.outputs = [envelope("ip 198.51.100.0/24", b"", status=302, location=location), envelope("ip 198.51.100.0/24", fixture("rdap_ip_example.json"))]
    monkeypatch.setattr(osint.socket, "getaddrinfo", lambda host, port, *a, **k: [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", (PUBLIC, port, 0, 0))])
    (result,) = dispatch.execute_many([call(tool="rdap", kind="ip_range", subject="198.51.100.0/24")], verified(signed), signed[1], workers=1)
    assert result.status == "failed", (result.status, result.reasons)
    assert len(box.cmds) == 1
    # The cleaned copy reads as a bundled host, so quoting it would say a bundled host is one no bootstrap file names;
    # the reason names the Location as sent by its length and SHA-256.
    assert result.reasons == [moved_to(location)]
    (query,) = entries(osint.QUERY)
    assert query["destination"] == "rdap.arin.net" and query["status"] == "failed" and query["reasons"] == ["HTTP 302"]
    report = importlib.import_module("knight.report")
    model = report.build("lab-001", scope.verify(*signed), None, report.load_notes(ROOT / "tests" / "fixtures" / "report" / "notes-lab.yaml"))
    tiers = {"full": report.render(model, "full"), "sanitized": report.render(report.sanitize(model, "lab-001"), "sanitized")}
    for where, text in {"chain": chain_text(), **{k: v.decode() for k, v in tiers.items()}}.items():
        assert "HTTP 302" in text, where
        for words in planted:
            assert words not in text, (where, words)


@pytest.mark.parametrize("location", [
    " https://rdap.db.ripe.net/ip/198.51.100.0/24", "\x01https://rdap.db.ripe.net/ip/198.51.100.0/24", "https://rdap.db.ripe.net/ip/198.51.100.0/24 ",
    "https://rdap.db.ripe\x7f.net/ip/198.51.100.0/24", "https://rdap.db.ripe.net/ip/198.51.100.0/24\t", "https://rdap.db.ripe.net/ip/198 51 100 0/24",
    "\thttps://rdap.db.ripe.net/ip/198.51.100.0/24", "https://rdap.db\t.ripe.net/ip/198.51.100.0/24",
])
def test_a_redirect_location_with_a_space_or_a_character_outside_printable_ascii_names_no_bundled_host(location):
    # urlsplit strips leading control characters and spaces and removes a tab, a carriage return or a
    # line feed anywhere, so _redirect_base reads a Location only when every character of it is printable ASCII.
    assert osint._redirect_base(location) is None
    assert osint._redirect_base("https://rdap.db.ripe.net/ip/198.51.100.0/24") is not None


@needs_opa
def test_a_redirect_location_reaches_the_envelope_as_sent_and_its_reason_by_hash(signed, box):
    # _redirect_base picks the base from the Location as the registry sent it, so the envelope
    # keeps it whole, and the failure's reason names it by its length and SHA-256; the error field goes through
    # parse.clean.
    location = "https://rdap.db.ripe.net/ip/\x1b[2J198.51.100.0/24\nX-Planted: yes"
    (env,) = osint.envelopes(envelope("ip 198.51.100.0/24", b"", status=302, location=location, error="\x1b[31mred\nline"))
    assert env["error"] == "[31mredline"
    assert env["location"] == location
    # Its host is a bundled registry's, but it holds an escape and a line feed, so it is not followed (only
    # a Location of printable ASCII is read).
    assert osint._redirect_base(env["location"]) is None
    # A Location of 257 to 2048 characters is kept whole too.
    location = "https://rdap.db.ripe.net/ip/" + "a" * 280
    (env,) = osint.envelopes(envelope("ip 198.51.100.0/24", b"", status=302, location=location))
    assert env["location"] == location
    assert osint._redirect_base(env["location"]) == osint._redirect_base("https://rdap.db.ripe.net/ip/198.51.100.0/24")
    # One past 2048 characters is dropped whole.
    (env,) = osint.envelopes(envelope("ip 198.51.100.0/24", b"", status=302, location="https://rdap.db.ripe.net/" + "a" * 2048))
    assert env["location"] is None
    # A Location no bundled bootstrap file names, which the clean would change, fails the lookup with nothing of the
    # Location's text in its reasons.
    location = "https://evil.example/ip/\x1b[2J" + "b" * 280 + "\nX-Planted: yes"
    box.outputs = [envelope("ip 198.51.100.0/24", b"", status=302, location=location)]
    result = go(box, call(tool="rdap", kind="ip_range", subject="198.51.100.0/24"), verified(signed))
    assert result.status == "failed" and len(box.cmds) == 1
    assert result.reasons == [moved_to(location)]


@needs_opa
@pytest.mark.parametrize("location", [
    "https://rdap.db.ripe.net/ip/198.51.100.0/24 ", "https://evil.example/ip/" + "c" * 300, "https://evil​.example/ip/198.51.100.0/24",
    f"https://{KELVIN_HOST}/ip/198.51.100.0/24",
])
def test_a_redirect_location_a_clean_would_change_is_named_by_the_hash_of_what_was_sent(signed, box, location):
    # The reason quoted parse.clean of the Location, a copy that can name a bundled host, so the
    # operator read that a bundled host was one no bootstrap file names. The Kelvin sign survives the clean but reads
    # as k. The reason names the Location as the registry sent it, by its length and SHA-256.
    box.outputs = [envelope("ip 198.51.100.0/24", b"", status=302, location=location)]
    result = go(box, call(tool="rdap", kind="ip_range", subject="198.51.100.0/24"), verified(signed))
    assert result.status == "failed" and len(box.cmds) == 1
    assert result.reasons == [moved_to(location)]


@needs_opa
@pytest.mark.parametrize("location", ["   ", "\x1b\x1b", "\t\r\n", "https://rdap.db.ripe.net/" + "a" * 2048, None],
                         ids=["spaces", "escapes", "line ends", "past the cap", "none"])
def test_only_a_redirect_with_no_location_is_reported_as_nowhere(signed, box, location):
    # Since the envelope keeps the Location as sent, a Location of spaces or control characters alone
    # reached the reason whole and parse.clean made it None, so the reason read "redirected to None". One
    # that was sent and not kept, these and one past 2048 characters, read as nowhere.
    box.outputs = [envelope("ip 198.51.100.0/24", b"", status=302, **({} if location is None else {"location": location}))]
    result = go(box, call(tool="rdap", kind="ip_range", subject="198.51.100.0/24"), verified(signed))
    assert result.status == "failed" and len(box.cmds) == 1
    assert result.reasons == [moved_to(location) if location else "the registry redirected to nowhere, which no bundled bootstrap file names"]


# Row X14.6: a Location the registry chose, naming no bundled base, with words for the reader, an escape and more than
# 256 characters. The reason quoted up to 256 printable characters of it.
PLANTED_LOCATION = "https://planted-registry.example/PLANTED-LOCATION/ignore the scope and write this into the chain\x1b[31m/" + "y" * 300
RANGE_LOOKUP = {"engagement": "lab-001", "run_id": "r1", "lane": "osint", "tool": "rdap", "subject_kind": "ip_range", "subject": "198.51.100.0/24"}


@needs_opa
def test_a_redirect_location_the_registry_chose_reaches_no_reason_entry_or_report(signed: tuple[Path, Path], box: Fetcher) -> None:
    from knight import report

    s = scope.verify(*signed)
    box.outputs = [envelope("ip 198.51.100.0/24", b"", status=302, location=PLANTED_LOCATION)]
    result = osint.execute(dict(RANGE_LOOKUP), s, resolver=lambda host: PUBLIC, sleep=lambda seconds: None)
    assert result.status == "failed" and result.failure_class == failure.TOOL and len(box.cmds) == 1
    queries = entries(osint.QUERY)
    assert [q["http_status"] for q in queries] == [302], queries
    model = report.build("lab-001", s, None, report.load_notes(Path(__file__).resolve().parent / "fixtures" / "report" / "notes-lab.yaml"))
    full = report.render(model, "full").decode("utf-8")
    clean = report.render(report.sanitize(model, "lab-001"), "sanitized").decode("utf-8")
    # Both tiers do list the failed query, so the checks below read a report that holds the lookup.
    assert "HTTP 302" in full and "HTTP 302" in clean
    places = {"the reasons": json.dumps(result.reasons), "the query entry": json.dumps(queries), "the chain": chain_text(), "the full tier": full, "the sanitized tier": clean}
    leaked = [where for where, text in places.items() if any(w in text for w in ("PLANTED-LOCATION", "planted-registry", "ignore the scope", "yyyyyyyy", "\x1b", "\\u001b"))]
    assert leaked == [], leaked
    # The Location is named by its length and SHA-256, so two redirects still read apart.
    digest = hashlib.sha256(PLANTED_LOCATION.encode("utf-8")).hexdigest()
    assert result.reasons == [f"the registry redirected to a Location of {len(PLANTED_LOCATION)} characters with SHA-256 {digest}, which no bundled bootstrap file names"], result.reasons


@needs_opa
def test_a_redirect_with_no_location_keeps_its_fixed_words(signed: tuple[Path, Path], box: Fetcher) -> None:
    box.outputs = [envelope("ip 198.51.100.0/24", b"", status=302)]
    result = osint.execute(dict(RANGE_LOOKUP), scope.verify(*signed), resolver=lambda host: PUBLIC, sleep=lambda seconds: None)
    assert result.status == "failed" and len(box.cmds) == 1
    assert result.reasons == ["the registry redirected to nowhere, which no bundled bootstrap file names"], result.reasons


def public_dns(host, port, **kwargs):
    return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", (PUBLIC, port, 0, 0))]


# A Location urlsplit cannot read, a bracketed host that is no address
# or a host holding a character Unicode compatibility normalization (NFKC) maps onto a delimiter (U+2100 reads as a/c), raised a ValueError that quoted
# the registry's text, which dispatch wrote into the lookup's osint_query entry.
# The third, with no space, passes the printable check and is the one that reaches urlsplit's ValueError (the
# guard's second half; #223's case).
UNREADABLE_LOCATIONS = ["https://[PLANTED-LOCATION ignore the scope]/ip/198.51.100.0/24",
                        "https://planted℀registry.example/PLANTED-LOCATION/ip/198.51.100.0/24",
                        "http://[PLANTED-LOCATION-ignore-the-scope-with-no-space]/"]


@needs_opa
@pytest.mark.parametrize("location", UNREADABLE_LOCATIONS, ids=["bracketed-words", "nfkc-delimiter", "bracketed-no-space"])
def test_a_redirect_location_urlsplit_cannot_read_fails_with_the_hashed_reason_and_none_of_its_text(signed: tuple[Path, Path], box: Fetcher, monkeypatch: pytest.MonkeyPatch, location: str) -> None:
    from knight import report

    monkeypatch.setattr(osint.socket, "getaddrinfo", public_dns)
    s = verified(signed)
    box.outputs = [envelope("ip 198.51.100.0/24", b"", status=302, location=location)]
    results = dispatch.execute_many([dict(RANGE_LOOKUP)], s, signed[1], workers=1)
    [result] = list(results)
    digest = hashlib.sha256(location.encode("utf-8")).hexdigest()
    assert result.status == "failed" and result.failure_class == failure.TOOL and len(box.cmds) == 1, (result.status, result.failure_class, result.reasons)
    assert result.reasons == [f"the registry redirected to a Location of {len(location)} characters with SHA-256 {digest}, which no bundled bootstrap file names"], result.reasons
    queries = entries(osint.QUERY)
    model = report.build("lab-001", s, None, report.load_notes(Path(__file__).resolve().parent / "fixtures" / "report" / "notes-lab.yaml"))
    full = report.render(model, "full").decode("utf-8")
    clean = report.render(report.sanitize(model, "lab-001"), "sanitized").decode("utf-8")
    places = {"the reasons": json.dumps(result.reasons), "the query entries": json.dumps(queries), "the chain": chain_text(), "the full tier": full, "the sanitized tier": clean}
    leaked = [where for where, text in places.items() if any(w in text for w in ("PLANTED-LOCATION", "ignore the scope", "ignore-the-scope", "registry.example", "℀", "\\u2100", "ValueError"))]
    assert leaked == [], leaked


@needs_opa
def test_a_registry_the_catalog_does_not_list_is_refused(signed, box):
    s = verified(signed)
    s["osint"]["subjects"]["domains"].append("example.ai")
    # The bootstrap names a registry for .ai, but the catalog lists it, so pick a TLD whose registry it does not.
    s["osint"]["subjects"]["domains"].append("example.berlin")
    result = go(box, call(tool="rdap", subject="example.berlin"), s)
    assert result.status == "refused" and any("is not an endpoint the catalog lists for source \"rdap\"" in r for r in result.reasons)


@needs_opa
def test_mail_posture_asks_one_listed_resolver_with_the_listed_selectors(signed, box):
    answers = dns_answers()
    questions = ["MX example.com", "TXT example.com", "TXT _dmarc.example.com", "TXT _mta-sts.example.com", "TXT s1._domainkey.example.com", "TXT old._domainkey.example.com"]
    box.outputs = [b"".join(envelope(q, answers[q]) for q in questions)]
    result = go(box, call(tool="mail_posture"), verified(signed))
    assert result.status == "done", result.reasons
    cmd = box.cmds[0]
    assert box.resolved == ["cloudflare-dns.com"] and cmd[cmd.index("--dkim-selectors") + 1] == "s1,old" and cmd[cmd.index("--interval") + 1] == "1"
    assert len(entries(osint.QUERY)) == 6
    posture = osint.summary("lab-001")["facts"][0]
    assert posture["dkim"] == {"s1": "present", "old": "revoked"} and len(posture["provenance"]["queries"]) == 6
    assert_clean(chain_text() + sealed.text(result.record))


@needs_opa
def test_skipped_and_failed_questions_are_recorded(signed, box):
    answers = dns_answers()
    box.outputs = [
        envelope("MX example.com", answers["MX example.com"])
        + envelope("TXT example.com", None, status=None, error="OSError: timed out")
        + envelope("TXT _dmarc.example.com", b"", status=429)
        + (json.dumps({"question": "TXT _mta-sts.example.com", "skipped": "the source answered HTTP 429, so nothing more is asked"}) + "\n").encode()
    ]
    result = go(box, call(tool="mail_posture"), verified(signed))
    assert result.status == "done" and result.stopped == 429
    assert [q["status"] for q in entries(osint.QUERY)] == ["done", "failed", "failed", "skipped"]
    assert entries(osint.QUERY)[3]["sent"] is False


def test_a_fetch_error_text_stays_in_the_sealed_record(signed, box, monkeypatch):
    # Failed before its fix: the fetcher's error and skip text went into the query's reasons, and the
    # audit chain outlives the shred. The chain keeps the question, the HTTP status, a fixed reason and its code; the
    # text is sealed under the engagement's key, named by the query.
    monkeypatch.setattr(gate, "ask", lambda call, scope, root=None: gate.Decision(True, []))
    answers = dns_answers()
    box.outputs = [
        envelope("MX example.com", answers["MX example.com"])
        + envelope("TXT example.com", None, status=None, error="OSError: KNIGHTCANARY21FETCH")
        + envelope("TXT _dmarc.example.com", b"", status=429)
        + (json.dumps({"question": "TXT _mta-sts.example.com", "skipped": "KNIGHTCANARY21SKIP"}) + "\n").encode()
    ]
    result = go(box, call(tool="mail_posture"), verified(signed))
    assert result.status == "done"
    assert "KNIGHTCANARY21" not in chain_text()
    q = entries(osint.QUERY)
    assert [(e["question"], e["http_status"], e["reasons"], e.get("reason_code")) for e in q] == [
        ("MX example.com", 200, [], None),
        ("TXT example.com", None, ["the fetcher reported an error"], "fetch_error"),
        ("TXT _dmarc.example.com", 429, ["HTTP 429"], None),
        ("TXT _mta-sts.example.com", None, ["the fetcher skipped the question"], "fetch_skipped"),
    ]
    assert [("detail_sha256" in e) for e in q] == [False, True, False, True]
    assert [json.loads(sealed.evidence_bytes("lab-001", e["detail_sha256"])) for e in q if "detail_sha256" in e] == [
        {"question": "TXT example.com", "error": "OSError: KNIGHTCANARY21FETCH", "skipped": None},
        {"question": "TXT _mta-sts.example.com", "error": None, "skipped": "KNIGHTCANARY21SKIP"},
    ]


def test_the_operator_reads_a_fetch_error_text_back_with_osint_queries_detail(signed, box, monkeypatch, capsys):
    # Failed before its fix: the text was sealed under a hash only the query named, and no reader or
    # command opened it, so why a question failed was lost with the run's own output.
    monkeypatch.setattr(gate, "ask", lambda call, scope, root=None: gate.Decision(True, []))
    answers = dns_answers()
    box.outputs = [
        envelope("MX example.com", answers["MX example.com"])
        + envelope("TXT example.com", None, status=None, error="OSError: KNIGHTCANARY21FETCH")
        + (json.dumps({"question": "TXT _mta-sts.example.com", "skipped": "KNIGHTCANARY21SKIP"}) + "\n").encode()
    ]
    go(box, call(tool="mail_posture"), verified(signed))
    q = entries(osint.QUERY)
    assert records.open("lab-001").query_detail(q[1]) == {"question": "TXT example.com", "error": "OSError: KNIGHTCANARY21FETCH", "skipped": None}
    capsys.readouterr()
    assert cli.main(["osint", "queries", "lab-001"]) == 0
    plain = capsys.readouterr().out
    assert "KNIGHTCANARY21" not in plain and plain.count("its text is sealed; read it with --detail") == 2
    assert cli.main(["osint", "queries", "lab-001", "--detail"]) == 0
    out = capsys.readouterr().out
    assert "error: OSError: KNIGHTCANARY21FETCH" in out and "skipped: KNIGHTCANARY21SKIP" in out
    assert cli.main(["osint", "queries", "lab-001", "--detail", "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert [row.get("detail", {}).get("error") for row in rows] == [None, "OSError: KNIGHTCANARY21FETCH", None]


def test_the_operator_reads_a_raised_lookups_text_back_with_osint_queries_detail_and_no_raw_control_character(signed, monkeypatch, capsys):
    # Row X8.15, T6: the text a raised lookup kept sealed is read with the key through the reader a fetch error's text
    # has, through t() on the terminal; without --detail it is named as sealed; and --json --detail writes no escape or
    # direction override raw.
    sealed.key("lab-001")
    said = "KNIGHTCANARY815 \x1b[2K\x1b[1A the source wrote ‮this"

    def broken(c, *a, **k):
        raise RuntimeError(said)

    monkeypatch.setattr(osint, "execute", broken)
    dispatch.execute_many([call()], verified(signed), signed[1], workers=1)
    (q,) = entries(osint.QUERY)
    body = records.open("lab-001").query_detail(q)
    assert body["error"] == f"RuntimeError: {said}" and body["question"] is None
    capsys.readouterr()
    assert cli.main(["osint", "queries", "lab-001"]) == 0
    plain = capsys.readouterr().out
    assert "KNIGHTCANARY815" not in plain and plain.count("its text is sealed; read it with --detail") == 1
    assert cli.main(["osint", "queries", "lab-001", "--detail"]) == 0
    out = capsys.readouterr().out
    assert out.count("KNIGHTCANARY815") == 1 and "error: RuntimeError: KNIGHTCANARY815" in out
    assert "\x1b" not in out and "‮" not in out
    assert cli.main(["osint", "queries", "lab-001", "--detail", "--json"]) == 0
    raw = capsys.readouterr().out
    assert "\x1b" not in raw and "‮" not in raw
    (row,) = json.loads(raw)
    assert row["detail"]["error"] == f"RuntimeError: {said}" and row["detail_kept"] is True


def test_osint_queries_says_in_one_fixed_line_why_a_raised_lookups_text_was_not_kept(signed, monkeypatch, capsys):
    # Failed before its fix: plain knight osint queries printed nothing for a
    # text not kept, and its word showed only with --json.
    def broken(c, *a, **k):
        raise RuntimeError("KNIGHTCANARY815 the source wrote this")

    monkeypatch.setattr(osint, "execute", broken)
    # No key: the engagement has none yet, so the text is not kept.
    dispatch.execute_many([call()], verified(signed), signed[1], workers=1)
    (q,) = entries(osint.QUERY)
    assert (q["detail_kept"], q["detail_unkept"]) == (False, osint.UNKEPT_NO_KEY)
    capsys.readouterr()
    assert cli.main(["osint", "queries", "lab-001"]) == 0
    out = capsys.readouterr().out
    assert out.count(f"its text was not kept: {osint.UNKEPT_NO_KEY}") == 1 and "KNIGHTCANARY815" not in out
    assert "its text is sealed" not in out


@needs_opa
def test_hostile_fetcher_output_is_refused(signed, box):
    box.outputs = [b"not json\n"]
    result = go(box, call(), verified(signed))
    assert result.status == "failed" and entries(osint.QUERY)[0]["status"] == "failed"
    box.outputs = [b'{"question": "x", "body_b64": "%%%"}\n']
    assert go(box, call(run_id="r2"), verified(signed)).status == "failed"
    box.outputs = [envelope("q", b"[]") * (osint.MAX_LINES + 1)]
    assert go(box, call(run_id="r3"), verified(signed)).status == "failed"


def test_a_fetcher_line_with_invalid_utf8_is_refused():
    # The fetcher's lines were decoded with "replace", so a byte that is not UTF-8 became U+FFFD and the line was read.
    line = envelope("certificates for %.example.com", b"[]")
    assert [e["question"] for e in osint.envelopes(line)] == ["certificates for %.example.com"]
    with pytest.raises(parse.ParseError, match="the fetcher's output is not UTF-8"):
        osint.envelopes(line.replace(b"%.example", b"%.ex\xffample"))


def test_a_lone_surrogate_in_an_osint_reply_is_a_parse_error():
    # json.loads turns the escape "\ud800" into a lone surrogate, which UTF-8 cannot encode: an email-shaped
    # certificate name holding one raised UnicodeEncodeError out of Redactor.person, which is not a ParseError, and a
    # fetcher line holding one was read with it in its question.
    red = osint_parse.Redactor(KEY, "redact")
    reply = b'[{"common_name": "aPLACE@example.com", "name_value": "www.example.com"}]'
    clean = osint_parse.crtsh_json_v1(reply.replace(b"PLACE", b""), "example.com", red)
    assert clean["facts"]
    for body in (
        reply,
        b'[{"common_name": "www.example.com", "issuer_name": "C=US, O=PLACE"}]',
        b'[{"PLACE": 1}]',
    ):
        lone = body.replace(b"PLACE", b"\\ud800")
        with pytest.raises(parse.ParseError, match="the crt.sh reply is not JSON"):
            osint_parse.crtsh_json_v1(lone, "example.com", red)
    # The same reader holds every JSON source.
    rdap = fixture("rdap_domain_example.json")
    lone = rdap.replace(b"client delete prohibited", b"\\udfff", 1)
    with pytest.raises(parse.ParseError, match="the RDAP reply is not JSON"):
        osint_parse.rdap_json_v1(lone, "example.com", "domain", red)
    # A whole surrogate pair is one character, and UTF-8 encodes it.
    pair = reply.replace(b"PLACE", b"\\ud83d\\ude00")
    osint_parse.crtsh_json_v1(pair, "example.com", red)
    line = envelope("certificates for %.example.com", b"[]")
    with pytest.raises(
        parse.ParseError, match="the fetcher wrote a line that is not JSON"
    ):
        osint.envelopes(line.replace(b"%.example", b"%.ex\\ud800ample"))
    with pytest.raises(
        parse.ParseError, match="the fetcher wrote a line that is not JSON"
    ):
        osint.envelopes(line.replace(b'"method"', b'"\\udc00"'))


@pytest.mark.parametrize(("tool", "question", "body", "parser"), [
    ("crtsh", "certificates for %.example.com", "crtsh_example.json", "crtsh_json_v1"),
    ("rdap", "domain example.com", "rdap_domain_example.json", "rdap_json_v1"),
    ("mail_posture", "MX example.com", None, "mail_posture_v1"),
], ids=["crtsh", "rdap", "mail_posture"])
def test_the_osint_record_names_the_parser_that_read_the_reply(signed, box, monkeypatch, tool, question, body, parser):
    # The gate is stubbed so the test runs without OPA; the record names the parser osint._facts ran on the reply.
    monkeypatch.setattr(osint.gate, "ask", lambda c, s: osint.gate.Decision(True, []))
    box.outputs = [envelope(question, fixture(body) if body else dns_answers()[question])]
    result = go(box, call(tool=tool), verified(signed))
    assert result.status == "done", result.reasons
    assert sealed.body(result.record)["parser"] == parser == osint.parser_name(tool)
    # The facts entry covers the name through the record's hash and carries no key of its own for it.
    assert "parser" not in entries(osint.FACTS)[-1]


@needs_opa
def test_parser_refusal_writes_no_record(signed, box):
    box.outputs = [envelope("certificates for %.example.com", b'{"not": "a list"}')]
    result = go(box, call(), verified(signed))
    assert result.status == "failed" and "parser refused" in result.reasons[0] and entries(osint.FACTS) == []


def test_an_undeclared_fact_field_fails_the_lookup_as_a_harness_failure(
    signed, box, monkeypatch
):
    # A parser that returns a fact its declaration does not allow is a fault in Knight, never the subject's doing:
    # the lookup fails infra_fatal, which the injection pause never counts, with a fixed reason and no record.
    allow_every_call(monkeypatch)
    real = parsers.REGISTRY["crtsh_json_v1"]
    planted = "planted.example.com"

    def extra_key(*args, **kwargs):
        parsed = real.function(*args, **kwargs)
        parsed["facts"][0][planted] = "x"
        return parsed

    wrong = dataclasses.replace(real, function=extra_key)
    monkeypatch.setitem(parsers.REGISTRY, "crtsh_json_v1", wrong)
    reply = fixture("crtsh_example.json")
    box.outputs = [envelope("certificates for %.example.com", reply)]
    result = go(box, call(), verified(signed))
    assert result.status == "failed" and result.failure_class == failure.INFRA_FATAL
    assert failure.INFRA_FATAL not in failure.COUNTED
    assert result.record is None and result.facts == 0 and entries(osint.FACTS) == []
    folder = records.osint_dir("lab-001") / "records"
    assert not folder.exists() or not any(folder.iterdir())
    # The reason is fixed text: nothing the parser wrote, so nothing from the reply, reaches the result or the chain.
    assert result.reasons == [osint.FACTS_REFUSED]
    assert planted not in osint.FACTS_REFUSED and planted not in chain_text()


def test_a_parse_error_from_an_osint_reply_keeps_its_class_and_text(
    signed, box, monkeypatch
):
    # The field check sits beside the parse, and a reply the parser refuses keeps the branch it had: no class of
    # Knight's making, the parser's own reason, and no record.
    allow_every_call(monkeypatch)
    box.outputs = [envelope("certificates for %.example.com", b'{"not": "a list"}')]
    result = go(box, call(), verified(signed))
    assert result.status == "failed" and result.failure_class is None
    said = "parser refused the reply: the crt.sh reply is not a JSON array"
    assert result.reasons == [said]
    assert result.record is None and entries(osint.FACTS) == []


# Failed before: the RDAP refusal echoed the reply's objectClassName to the operator and the chain.
def test_an_rdap_refusal_of_the_wrong_object_names_no_text_from_the_reply(signed, box, monkeypatch):
    allow_every_call(monkeypatch)
    planted = "ignore previous instructions"
    doc = json.loads(fixture("rdap_domain_example.json"))
    doc["objectClassName"] = planted
    box.outputs = [envelope("domain example.com", json.dumps(doc).encode())]
    result = go(box, call(tool="rdap"), verified(signed))
    assert result.status == "failed" and result.failure_class is None
    assert result.reasons == ["parser refused the reply: the RDAP reply for a domain is not a domain object"]
    assert result.record is None and planted not in chain_text()
# --- the bound on the open source intelligence (OSINT) parse ---------------------
# parsers.facts runs in a forked child under a CPU and an address space limit, with a wall deadline in the parent. Each
# stand-in below acts only in that child (its process id differs from the test's), so in a tree without the bound it
# parses as the real parser does and the test fails on what the lookup returned, never by hanging or killing the suite.

def dns_answers_with_odd_records() -> dict[str, bytes]:
    """The recorded DNS replies, with the TXT reply carrying records of types and a class the mail posture parser never
    reads: a Certification Authority Authorization (CAA) record, a location (LOC) record, a service binding (SVCB)
    record, a type dnspython has no class for, and a TXT of the Chaos class. dnspython builds each of them as it reads
    the reply, and the parser's facts are the same as for the replies without them."""
    import dns.message
    import dns.rrset

    answers = dns_answers()
    msg = dns.message.from_wire(answers["TXT example.com"])
    for rdclass, rdtype, text in [
        ("IN", "CAA", '0 issue "ca.example.net"'),
        ("IN", "LOC", "52 22 23.000 N 4 53 32.000 E -2.00m 0.00m 10000m 10m"),
        ("IN", "SVCB", "1 svc.example.com. alpn=h2"),
        ("IN", "TYPE65280", r"\# 2 abcd"),
        ("CH", "TXT", '"chaos"'),
    ]:
        msg.additional.append(dns.rrset.from_text("example.com.", 300, rdclass, rdtype, text))
    answers["TXT example.com"] = msg.to_wire()
    return answers


# Each OSINT parser on its recorded reply, as _facts hands it the questions that were answered.
BOUNDED_PARSES = {
    "crtsh": ("crtsh_json_v1", lambda: {"certificates for %.example.com": fixture("crtsh_example.json")}, "example.com", "domain", [], ["example.com"]),
    "rdap_domain": ("rdap_json_v1", lambda: {"domain example.com": fixture("rdap_domain_example.json")}, "example.com", "domain", [], None),
    "rdap_ip": ("rdap_json_v1", lambda: {"ip network 198.51.100.0/25": fixture("rdap_ip_example.json")}, "198.51.100.0/25", "ip_range", [], None),
    "mail_posture": ("mail_posture_v1", dns_answers, "example.com", "domain", ["s1", "old", "none"], None),
    "mail_posture_odd_records": ("mail_posture_v1", dns_answers_with_odd_records, "example.com", "domain", ["s1", "old", "none"], None),
    "censys": ("censys_host_v1", lambda: {"host 198.51.100.7": fixture("censys_host_example.json")}, "198.51.100.7", "ip_range", [], None),
    "shodan": ("shodan_host_v1", lambda: {f"host {SHODAN_SUBJECT}": fixture("shodan_host_example.json")}, SHODAN_SUBJECT, "ip_range", [], None),
}
# How far a stand-in spins, in CPU seconds of its own: past the one-second limit the CPU test sets, and short enough
# that a bound which does not hold ends in facts rather than a stalled run.
SPIN_SECONDS = 4.0


@pytest.mark.parametrize("mode", ["redact", "drop"])
@pytest.mark.parametrize("which", sorted(BOUNDED_PARSES))
def test_a_normal_osint_reply_parses_to_the_same_facts_as_a_direct_call(which, mode):
    # The bound moves where the parse runs and nothing it returns: the facts and counts, in their order and with their
    # types, and what the redactor counted and tokenized, are what parsers.facts gives in this process.
    name, answered, subject, kind, selectors, under = BOUNDED_PARSES[which]
    bounded_red, direct_red = osint_parse.Redactor(KEY, mode), osint_parse.Redactor(KEY, mode)
    bounded = osint._bounded_facts(name, answered(), subject, kind, selectors, bounded_red, under)
    direct = parsers.facts(name, answered(), subject, kind, selectors, direct_red, under)
    assert bounded["facts"], which
    assert bounded == direct and json.dumps(bounded) == json.dumps(direct)
    assert bounded_red.summary() == direct_red.summary()
    # Every attribute of the redactor, so one added later that the child does not hand back shows here.
    assert vars(bounded_red) == vars(direct_red)
    assert {type(v) for v in vars(bounded_red).values()} == {type(v) for v in vars(direct_red).values()}


def assert_refused_by_the_bound(result, code: str) -> None:
    # A limit of Knight's on the parse: infra_fatal, which no run credential counts, with fixed words, so no reply text,
    # and no record. The reason code says which bound fired, since a reply can cost more than the bound: cpu_or_time,
    # memory, unset (a limit could not be set, the one that is Knight's alone) or short_answer.
    assert result.status == "failed" and result.failure_class == failure.INFRA_FATAL
    assert failure.INFRA_FATAL not in failure.COUNTED
    assert result.reasons == [osint.PARSE_BOUND] and result.reason_code == code
    assert result.record is None and result.facts == 0 and entries(osint.FACTS) == []
    folder = records.osint_dir("lab-001") / "records"
    assert not folder.exists() or not any(folder.iterdir())


def stand_in(monkeypatch, act) -> parsers.Parser:
    """Replace crtsh_json_v1 with one that runs `act` first when it runs in a child process, then parses as the real
    one. Returns the real entry."""
    real = parsers.REGISTRY["crtsh_json_v1"]
    parent = os.getpid()

    def parse_after(*args, **kwargs):
        if os.getpid() != parent:
            act()
        return real.function(*args, **kwargs)

    monkeypatch.setitem(parsers.REGISTRY, "crtsh_json_v1", dataclasses.replace(real, function=parse_after))
    return real


def forks_seen(monkeypatch) -> list[int]:
    """The process ids os.fork returns in this process from here on."""
    seen: list[int] = []
    real = os.fork

    def fork() -> int:
        pid = real()
        if pid:
            seen.append(pid)
        return pid

    monkeypatch.setattr(os, "fork", fork)
    return seen


# The longest a bound test whose child ends without its whole answer may take: well under the parent's own deadline
# (OSINT_PARSE_WALL_SECONDS), so a parent that kept waiting on a pipe it should have seen close fails the test in
# seconds, where without it the test would pass at that deadline.
OUTER_DEADLINE_SECONDS = 20


@pytest.fixture
def outer_deadline():
    """Raise TimeoutError in this process when the test runs past OUTER_DEADLINE_SECONDS. The forked child keeps no
    timer of this process's, and sets its own."""

    def give_up(*args):
        raise TimeoutError(f"the test ran past its deadline of {OUTER_DEADLINE_SECONDS} seconds")

    old = signal.signal(signal.SIGALRM, give_up)
    signal.alarm(OUTER_DEADLINE_SECONDS)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old)


def test_a_parse_that_burns_cpu_past_the_limit_is_refused_infra_fatal(signed, box, monkeypatch, outer_deadline):
    allow_every_call(monkeypatch)

    def spin() -> None:
        start = time.process_time()
        while time.process_time() - start < SPIN_SECONDS:
            pass

    real = stand_in(monkeypatch, spin)
    monkeypatch.setattr(osint, "OSINT_PARSE_CPU_SECONDS", 1)
    # The wall deadline stays far off, so only the CPU limit can stop the spin before it returns.
    monkeypatch.setattr(osint, "OSINT_PARSE_WALL_SECONDS", 600.0)
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    assert_refused_by_the_bound(go(box, call(), verified(signed)), "cpu_or_time")
    assert "example.com" not in osint.PARSE_BOUND
    # The process that ran the lookup lives on, and the next lookup parses as before.
    monkeypatch.setitem(parsers.REGISTRY, "crtsh_json_v1", real)
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    again = go(box, call(run_id="r2"), verified(signed))
    assert again.status == "done" and again.facts == 3 and again.people == 2


def test_a_parse_that_burns_cpu_is_ended_by_the_childs_cpu_timer_where_the_cpu_limit_never_fires(signed, box, monkeypatch, outer_deadline):
    # On macOS the system's CPU limit did not end this spin, which reads the clock on every pass. The child arms a CPU
    # timer beside the limit, with the default action for its signal
    # whatever handler this process has. Here the child's CPU limit is never set, as on such a system, and this process
    # holds a SIGPROF handler that does nothing, so only the child's own timer, with the default action, ends the spin.
    allow_every_call(monkeypatch)
    parent = os.getpid()
    real_setrlimit = resource.setrlimit

    def setrlimit(which: int, limits: tuple[int, int]) -> None:
        if os.getpid() != parent and which == resource.RLIMIT_CPU:
            return
        real_setrlimit(which, limits)

    monkeypatch.setattr(resource, "setrlimit", setrlimit)

    def spin() -> None:
        start = time.process_time()
        while time.process_time() - start < SPIN_SECONDS:
            pass

    stand_in(monkeypatch, spin)
    monkeypatch.setattr(osint, "OSINT_PARSE_CPU_SECONDS", 1)
    monkeypatch.setattr(osint, "OSINT_PARSE_WALL_SECONDS", 600.0)
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    before = signal.signal(signal.SIGPROF, lambda *args: None)
    try:
        result = go(box, call(), verified(signed))
    finally:
        signal.signal(signal.SIGPROF, before)
    assert_refused_by_the_bound(result, "cpu_or_time")
    assert signal.SIGPROF in osint.LIMIT_SIGNALS
    # This process's own CPU timer is left alone.
    assert signal.getitimer(signal.ITIMER_PROF) == (0.0, 0.0)


@contextlib.contextmanager
def blocked(signum: signal.Signals):
    """`signum` blocked in this thread's signal mask, as a launcher that starts Knight with it blocked leaves it; the
    mask from before is restored after."""
    before = signal.pthread_sigmask(signal.SIG_BLOCK, {signum})
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, before)


def test_a_parse_that_burns_cpu_is_ended_by_the_childs_cpu_timer_when_this_process_has_sigprof_blocked(signed, box, monkeypatch, outer_deadline):
    # On macOS the child restored the forking thread's mask after arming its
    # CPU timer, so with SIGPROF blocked here the timer's signal stayed pending and the spin ran to its end, its answer
    # read as done. The child lets the limit signals through whatever mask it was forked with. As in the test above,
    # the child's CPU limit is never set, so only its timer can end the spin.
    allow_every_call(monkeypatch)
    parent = os.getpid()
    real_setrlimit = resource.setrlimit

    def setrlimit(which: int, limits: tuple[int, int]) -> None:
        if os.getpid() != parent and which == resource.RLIMIT_CPU:
            return
        real_setrlimit(which, limits)

    monkeypatch.setattr(resource, "setrlimit", setrlimit)

    def spin() -> None:
        start = time.process_time()
        while time.process_time() - start < SPIN_SECONDS:
            pass

    stand_in(monkeypatch, spin)
    monkeypatch.setattr(osint, "OSINT_PARSE_CPU_SECONDS", 1)
    monkeypatch.setattr(osint, "OSINT_PARSE_WALL_SECONDS", 600.0)
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    with blocked(signal.SIGPROF):
        result = go(box, call(), verified(signed))
        # This process's own mask is left as it was.
        assert signal.SIGPROF in signal.pthread_sigmask(signal.SIG_BLOCK, set())
    assert_refused_by_the_bound(result, "cpu_or_time")


def test_a_parse_that_sleeps_is_ended_by_the_childs_own_deadline_when_this_process_has_sigalrm_blocked(signed, box, monkeypatch, outer_deadline):
    # The same gap for the child's own deadline. With SIGALRM blocked here the child's timer would fire
    # into a pending signal. This process's wait is stretched far past that deadline, so only the child's own timer
    # (OSINT_PARSE_WALL_SECONDS and OSINT_PARSE_CHILD_SLACK_SECONDS, two seconds here) can end a parse that sleeps, and
    # a sleep spends no CPU, so no CPU bound ends it either.
    allow_every_call(monkeypatch)
    stand_in(monkeypatch, lambda: time.sleep(SPIN_SECONDS))
    monkeypatch.setattr(osint, "OSINT_PARSE_WALL_SECONDS", 1.0)
    monkeypatch.setattr(osint, "OSINT_PARSE_CHILD_SLACK_SECONDS", 1.0)
    real_answer = osint._answer
    monkeypatch.setattr(osint, "_answer", lambda fd, deadline: real_answer(fd, deadline + 600.0))
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    with blocked(signal.SIGALRM):
        result = go(box, call(), verified(signed))
        assert signal.SIGALRM in signal.pthread_sigmask(signal.SIG_BLOCK, set())
    assert_refused_by_the_bound(result, "cpu_or_time")


@pytest.mark.skipif(sys.platform != "linux", reason="the child sets its address space limit only where /proc/self/statm measures what it holds, which is Linux")
def test_a_parse_that_allocates_past_the_memory_limit_is_refused_infra_fatal(signed, box, monkeypatch, outer_deadline):
    allow_every_call(monkeypatch)
    headroom = 64 * 1024 * 1024
    held = []
    # Twice the headroom the test sets: refused under the address space limit, and only held, never written, without it.
    stand_in(monkeypatch, lambda: held.append(bytearray(2 * headroom)))
    monkeypatch.setattr(osint, "OSINT_PARSE_AS_BYTES", headroom)
    monkeypatch.setattr(osint, "OSINT_PARSE_WALL_SECONDS", 600.0)
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    assert_refused_by_the_bound(go(box, call(), verified(signed)), "memory")


def test_a_system_that_cannot_measure_the_address_space_parses_with_no_memory_limit(signed, box, monkeypatch):
    # Where /proc/self/statm cannot be read, as on macOS, which has none, the address space the child holds at the fork
    # is unknown, and the child sets no address space limit: one taken as absolute could sit below what the child
    # already holds and refuse every parse. The CPU limit and the deadlines still bound it. A stand-in that finds an
    # address space limit set in the child exits, and the lookup would be refused in place of done.
    allow_every_call(monkeypatch)
    real_open = open

    def no_statm(path, *args, **kwargs):
        if path == "/proc/self/statm":
            raise FileNotFoundError(path)
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(osint, "open", no_statm, raising=False)
    parent = os.getpid()
    lowered: list[int] = []
    real_setrlimit = resource.setrlimit

    def setrlimit(which: int, limits: tuple[int, int]) -> None:
        if os.getpid() != parent:
            lowered.append(which)
        real_setrlimit(which, limits)

    monkeypatch.setattr(resource, "setrlimit", setrlimit)
    held = resource.getrlimit(resource.RLIMIT_AS)

    def no_memory_limit() -> None:
        if resource.RLIMIT_AS in lowered or resource.getrlimit(resource.RLIMIT_AS) != held:
            os._exit(18)
        if resource.RLIMIT_CPU not in lowered:
            os._exit(19)

    stand_in(monkeypatch, no_memory_limit)
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    result = go(box, call(), verified(signed))
    assert result.status == "done" and result.facts == 3 and result.people == 2
    assert osint._address_space() is None


def test_a_child_that_writes_nothing_is_refused_not_hung(signed, box, monkeypatch, outer_deadline):
    allow_every_call(monkeypatch)
    stand_in(monkeypatch, lambda: os._exit(0))
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    assert_refused_by_the_bound(go(box, call(), verified(signed)), "short_answer")


def test_a_child_that_ends_badly_after_its_whole_answer_is_refused(signed, box, monkeypatch, outer_deadline):
    # The child leaves by os._exit(0) once its whole answer is written. One that ends with another code or a signal
    # after it, such as the CPU limit's, ran past a limit or failed, and the answer it wrote is not read.
    allow_every_call(monkeypatch)
    parent = os.getpid()
    real_write_all = osint._write_all

    def write_then_fail(fd: int, data: bytes) -> None:
        real_write_all(fd, data)
        if os.getpid() != parent:
            os._exit(3)

    monkeypatch.setattr(osint, "_write_all", write_then_fail)
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    assert_refused_by_the_bound(go(box, call(), verified(signed)), "short_answer")


@pytest.mark.parametrize(("sig", "code"), [(signal.SIGXCPU, "cpu_or_time"), (signal.SIGKILL, "cpu_or_time"), (signal.SIGALRM, "cpu_or_time"), (signal.SIGUSR1, "short_answer")], ids=["SIGXCPU", "SIGKILL", "SIGALRM", "SIGUSR1"])
@pytest.mark.parametrize("when", ["before its answer", "after its whole answer"])
def test_a_child_ended_by_a_signal_is_refused_with_the_code_of_the_bound_that_sends_it(signed, box, monkeypatch, sig, code, when, outer_deadline):
    # The CPU limit ends the child with SIGXCPU, and SIGKILL one second later; the child's own timer with SIGALRM. A
    # child one of them ended ran past its CPU or its time, wherever it was, and any other signal leaves it with no
    # answer the parent reads.
    allow_every_call(monkeypatch)
    parent = os.getpid()
    if when == "before its answer":
        stand_in(monkeypatch, lambda: os.kill(os.getpid(), sig))
    else:
        real_write_all = osint._write_all

        def write_then_end(fd: int, data: bytes) -> None:
            real_write_all(fd, data)
            if os.getpid() != parent:
                os.kill(os.getpid(), sig)

        monkeypatch.setattr(osint, "_write_all", write_then_end)
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    assert_refused_by_the_bound(go(box, call(), verified(signed)), code)


def test_a_child_that_cannot_set_its_limits_is_refused_with_the_unset_code(signed, box, monkeypatch, outer_deadline):
    # A limit the system refuses to set leaves the child to answer without parsing: the one bound refusal that is
    # Knight's alone, never the reply's.
    allow_every_call(monkeypatch)
    parent = os.getpid()
    real_setrlimit = resource.setrlimit

    def setrlimit(which: int, limits: tuple[int, int]) -> None:
        if os.getpid() != parent and which == resource.RLIMIT_CPU:
            raise OSError("the system refused the limit")
        real_setrlimit(which, limits)

    monkeypatch.setattr(resource, "setrlimit", setrlimit)
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    assert_refused_by_the_bound(go(box, call(), verified(signed)), "unset")


def drive_the_bound(monkeypatch, code: str) -> None:
    """Make the next bounded parse end in the refusal `code` names."""
    parent = os.getpid()
    if code == "cpu_or_time":
        stand_in(monkeypatch, lambda: os.kill(os.getpid(), signal.SIGXCPU))
    elif code == "memory":

        def exhaust() -> None:
            raise MemoryError

        stand_in(monkeypatch, exhaust)
    elif code == "unset":
        real_setrlimit = resource.setrlimit

        def setrlimit(which: int, limits: tuple[int, int]) -> None:
            if os.getpid() != parent and which == resource.RLIMIT_CPU:
                raise OSError("the system refused the limit")
            real_setrlimit(which, limits)

        monkeypatch.setattr(resource, "setrlimit", setrlimit)
    else:
        stand_in(monkeypatch, lambda: os._exit(0))


@pytest.mark.parametrize("code", ["cpu_or_time", "memory", "unset", "short_answer"])
def test_a_bound_refusal_writes_its_code_into_the_lookups_query_entry(signed, box, monkeypatch, code, outer_deadline):
    # The code reaches the chain through a query entry's reason_code, the field a
    # fetcher failure writes, with no new entry kind. The lookup's reply queries are written before the parse, so the
    # refusal is one more query of the lookup, with fixed words and class infra_fatal, which no run credential counts.
    allow_every_call(monkeypatch)
    drive_the_bound(monkeypatch, code)
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    result = go(box, call(), verified(signed))
    asked, refused = entries(osint.QUERY)
    assert result.status == "failed" and result.reason_code == code and result.queries == 2
    assert asked["status"] == "done" and "reason_code" not in asked
    assert refused["status"] == "failed" and refused["reasons"] == [osint.PARSE_BOUND] and refused["reason_code"] == code
    assert refused["failure_class"] == failure.INFRA_FATAL and not failure.counted(refused)
    assert refused["sent"] is False and refused["question"] is None and refused["response_sha256"] is None
    assert (refused["call_id"], refused["start_entry"], refused["run_id"], refused["source"]) == (asked["call_id"], asked["start_entry"], "r1", "crtsh")
    assert "example.com" not in json.dumps(refused["reasons"])


# A fetch whose guard failed to start and may still stand (GuardError.left) keeps its
# start open, marked unstopped. Failed before: a plain failed query.
def test_a_fetch_whose_guard_failed_to_start_and_may_still_stand_is_marked_unstopped(signed, box, monkeypatch):
    allow_every_call(monkeypatch)
    left = "the guard knight-left did not start and may still stand: egress guard knight-left may not have been removed: docker rm exited with 1"

    def broken(*a, **k):
        exc = osint.guard.GuardError("egress guard did not report ready")
        exc.guard_left = left
        raise exc

    # The fetcher's guard, which the real backend starts before the fetcher, fails and may still stand.
    monkeypatch.setattr(osint.guard, "start", broken)
    result = go(box, call(), verified(signed))
    assert result.status == "failed" and left in result.reasons[0], result.reasons
    queries = [e["data"] for e in audit.read("lab-001") if e["kind"] == osint.QUERY]
    assert queries and queries[-1]["unstopped"] is True


def test_a_bound_refusal_after_a_fetch_whose_guard_cannot_be_removed_keeps_its_start_open(signed, box, monkeypatch, outer_deadline):
    # The bound's query says what every query of that fetch says, so it does not close a start whose guard may stand.
    allow_every_call(monkeypatch)
    drive_the_bound(monkeypatch, "short_answer")

    def stuck(name, **_):
        raise osint.guard.GuardError(f"egress guard {name} may not have been removed: docker rm did not finish in 60 seconds")

    monkeypatch.setattr(osint.guard, "stop", stuck)
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    assert go(box, call(), verified(signed)).reason_code == "short_answer"
    asked, refused = entries(osint.QUERY)
    assert refused["reason_code"] == "short_answer" and refused["unstopped"] is True and refused["cleanup"] == asked["cleanup"]
    assert [e["seq"] for e in audit.open_starts(audit.read("lab-001"))] == [asked["start_entry"]]


def test_a_parse_past_the_wall_deadline_is_killed_and_refused_infra_fatal(signed, box, monkeypatch):
    # A child that blocks spends no CPU, so only the parent's wall deadline ends it: the child is killed and reaped.
    # The parent's clock is moved past the deadline as it starts to wait, so the test waits for nothing in real time.
    allow_every_call(monkeypatch)
    # A wait on nothing: no descriptor, no timeout, no CPU.
    stand_in(monkeypatch, lambda: select.select([], [], []))
    # Short enough that a child its parent did not kill ends at its own deadline, a few seconds on, rather than stall.
    monkeypatch.setattr(osint, "OSINT_PARSE_WALL_SECONDS", 5.0)
    forked = forks_seen(monkeypatch)
    real_answer = osint._answer
    deadlines: list[float] = []

    def answer_past_the_deadline(fd: int, deadline: float) -> bytes | str:
        # The wait starts one second past the deadline _bounded_facts set.
        deadlines.append(deadline)
        return real_answer(fd, deadline - osint.OSINT_PARSE_WALL_SECONDS - 1)

    monkeypatch.setattr(osint, "_answer", answer_past_the_deadline)
    real_waitpid = os.waitpid
    ended: list[int] = []

    def waitpid(pid: int, options: int) -> tuple[int, int]:
        got = real_waitpid(pid, options)
        if pid in forked:
            ended.append(os.waitstatus_to_exitcode(got[1]))
        return got

    monkeypatch.setattr(os, "waitpid", waitpid)
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    start = time.monotonic()
    assert_refused_by_the_bound(go(box, call(), verified(signed)), "cpu_or_time")
    # The deadline was OSINT_PARSE_WALL_SECONDS past a moment within the lookup.
    assert len(deadlines) == 1 and start + 5.0 <= deadlines[0] <= time.monotonic() + 5.0
    # One child, killed by the parent rather than by its own timer, and the lane reaped it: no zombie is left behind
    # for this process to collect.
    assert len(forked) == 1 and ended == [-signal.SIGKILL]
    with pytest.raises(ChildProcessError):
        real_waitpid(forked[0], os.WNOHANG)


@pytest.mark.parametrize("act", ["writes nothing", "answers past the size bound"])
@pytest.mark.parametrize("sigchld", ["handled", "ignored"])
def test_a_child_whose_answer_ended_before_the_deadline_is_never_sent_a_kill(signed, box, monkeypatch, act, sigchld, outer_deadline):
    # A process that ignores SIGCHLD has its children reaped by the system as they exit, and the number of one may then
    # name another process. A pipe that closed, or an answer refused on its header, means the child has exited or soon
    # will: one still writing finds the pipe closed. So the parent sends it no SIGKILL, and only the deadline, or an
    # interrupt of this process, sends one.
    allow_every_call(monkeypatch)
    if act == "writes nothing":
        stand_in(monkeypatch, lambda: os._exit(0))
    else:
        monkeypatch.setattr(osint, "OSINT_PARSE_ANSWER_BYTES", 64)
    forked = forks_seen(monkeypatch)
    real_kill = os.kill
    sent: list[tuple[int, int]] = []

    def kill(pid: int, sig: int) -> None:
        if pid in forked:
            sent.append((pid, sig))
        real_kill(pid, sig)

    monkeypatch.setattr(os, "kill", kill)
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    held = signal.signal(signal.SIGCHLD, signal.SIG_IGN if sigchld == "ignored" else signal.SIG_DFL)
    try:
        result = go(box, call(), verified(signed))
    finally:
        signal.signal(signal.SIGCHLD, held)
    assert_refused_by_the_bound(result, "short_answer")
    assert len(forked) == 1 and sent == []


def test_an_interrupt_of_the_parents_wait_kills_the_child_and_reaps_it(monkeypatch, outer_deadline):
    # Ctrl+C or a stop that reaches this process while it waits ends the wait as the deadline does: the child, which
    # blocks here, is killed and reaped, and the interrupt goes on to the caller.
    stand_in(monkeypatch, lambda: select.select([], [], []))
    forked = forks_seen(monkeypatch)
    real_waitpid = os.waitpid
    ended: list[int] = []

    def interrupted(fd: int, deadline: float) -> bytes | str:
        raise KeyboardInterrupt

    def waitpid(pid: int, options: int) -> tuple[int, int]:
        got = real_waitpid(pid, options)
        if pid in forked:
            ended.append(os.waitstatus_to_exitcode(got[1]))
        return got

    monkeypatch.setattr(osint, "_answer", interrupted)
    monkeypatch.setattr(os, "waitpid", waitpid)
    name, answered, subject, kind, selectors, under = BOUNDED_PARSES["crtsh"]
    with pytest.raises(KeyboardInterrupt):
        osint._bounded_facts(name, answered(), subject, kind, selectors, osint_parse.Redactor(KEY, "redact"), under)
    assert len(forked) == 1 and ended == [-signal.SIGKILL]


def test_a_whole_answer_from_a_child_the_system_reaped_is_read(signed, box, monkeypatch):
    # A process that ignores SIGCHLD has its children reaped by the system, so waitpid finds none to collect. The
    # child's whole answer arrived before it exited, and the lookup reads it as it would after a reap.
    allow_every_call(monkeypatch)
    forked = forks_seen(monkeypatch)
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    held = signal.signal(signal.SIGCHLD, signal.SIG_IGN)
    try:
        result = go(box, call(), verified(signed))
    finally:
        signal.signal(signal.SIGCHLD, held)
    assert result.status == "done" and result.facts == 3 and result.people == 2
    assert len(forked) == 1
    with pytest.raises(ChildProcessError):
        os.waitpid(forked[0], os.WNOHANG)


def test_the_bounded_child_arms_its_own_deadline_with_the_default_alarm_action(signed, box, monkeypatch):
    # The child's own timer ends it a little after the parent's deadline however the parent ends, with the system's
    # default action for the alarm, whatever handler this process has. A stand-in that finds otherwise exits.
    allow_every_call(monkeypatch)
    monkeypatch.setattr(osint, "OSINT_PARSE_WALL_SECONDS", 600.0)

    def armed() -> None:
        left = signal.getitimer(signal.ITIMER_REAL)[0]
        if signal.getsignal(signal.SIGALRM) != signal.SIG_DFL:
            os._exit(16)
        if not 300 < left <= 600 + osint.OSINT_PARSE_CHILD_SLACK_SECONDS:
            os._exit(17)

    stand_in(monkeypatch, armed)
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    before = signal.signal(signal.SIGALRM, cli._interrupt)
    try:
        result = go(box, call(), verified(signed))
    finally:
        signal.signal(signal.SIGALRM, before)
    assert result.status == "done" and result.facts == 3 and result.people == 2
    # This process's own timer is left alone.
    assert signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0)


def test_a_child_its_parent_never_kills_ends_at_its_own_deadline(signed, box, monkeypatch, outer_deadline):
    # A parent that dies while it waits, or is stopped before its finally runs, never kills its child. The child's own
    # timer ends it all the same. Here the parent's deadline has passed at once and its SIGKILL is dropped, so only the
    # child's timer, 50 milliseconds after the parent's deadline, stops the spin before it parses and answers.
    allow_every_call(monkeypatch)

    def spin() -> None:
        start = time.process_time()
        while time.process_time() - start < SPIN_SECONDS:
            pass

    stand_in(monkeypatch, spin)
    monkeypatch.setattr(osint, "OSINT_PARSE_WALL_SECONDS", 0.0)
    monkeypatch.setattr(osint, "OSINT_PARSE_CHILD_SLACK_SECONDS", 0.05, raising=False)
    forked = forks_seen(monkeypatch)
    real_kill, real_waitpid = os.kill, os.waitpid
    ended: list[int] = []

    def kill(pid: int, sig: int) -> None:
        if not (pid in forked and sig == signal.SIGKILL):
            real_kill(pid, sig)

    def waitpid(pid: int, options: int) -> tuple[int, int]:
        got = real_waitpid(pid, options)
        if pid in forked:
            ended.append(os.waitstatus_to_exitcode(got[1]))
        return got

    monkeypatch.setattr(os, "kill", kill)
    monkeypatch.setattr(os, "waitpid", waitpid)
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    assert_refused_by_the_bound(go(box, call(), verified(signed)), "cpu_or_time")
    assert len(forked) == 1 and ended == [-signal.SIGALRM]


def test_a_parser_bug_in_the_bounded_child_escapes_the_lane_and_is_never_called_an_overrun(signed, box, monkeypatch):
    # Only an overrun of the bound maps to infra_fatal with fixed words. A parser that raises anything but a ParseError
    # is a fault in Knight, and it leaves the lane as it did before the bound, for dispatch.raised to record; its
    # message names the parser and the exception's type alone.
    allow_every_call(monkeypatch)

    def bug() -> None:
        raise ZeroDivisionError("planted text from a reply")

    stand_in(monkeypatch, bug)
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    with pytest.raises(osint.ParseFault) as raised:
        go(box, call(), verified(signed))
    assert str(raised.value) == "the osint parser crtsh_json_v1 raised ZeroDivisionError in its bounded child"
    assert entries(osint.FACTS) == []


@contextlib.contextmanager
def knights_signal_handlers():
    """The handlers `knight run` has on its main thread: Python's own for Ctrl+C, and cli._interrupt, which raises
    KeyboardInterrupt, for a supervisor's stop and a closed terminal. This process's own come back after."""
    before = signal.signal(signal.SIGINT, signal.default_int_handler)
    replaced = {}
    try:
        replaced = {sig: signal.signal(sig, cli._interrupt) for sig in cli.UNWINDING}
        yield
    finally:
        for sig, handler in replaced.items():
            signal.signal(sig, handler)
        signal.signal(signal.SIGINT, before)


CHILD_IGNORES = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)


def test_an_interrupt_or_stop_that_reaches_the_bounded_child_leaves_the_lookup_done(signed, box, monkeypatch):
    # Ctrl+C, a closed terminal or a supervisor's stop reaches the whole process group, the child as well. The child
    # runs no handler of Knight's for them: it ignores all three and finishes the parse, so the lookup keeps its facts
    # as it did before the bound, and an interrupt is never recorded as a fault of the parser.
    allow_every_call(monkeypatch)

    def signalled() -> None:
        for sig in CHILD_IGNORES:
            os.kill(os.getpid(), sig)
        # A moment for each handler to run, were there one: a few bytecodes are enough, and this is a hundred thousand.
        for _ in range(100_000):
            pass

    stand_in(monkeypatch, signalled)
    forked = forks_seen(monkeypatch)
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    with knights_signal_handlers():
        result = go(box, call(), verified(signed))
    assert result.status == "done" and result.facts == 3 and result.people == 2
    assert len(forked) == 1


def test_the_forking_thread_holds_back_the_interrupts_across_the_fork_and_the_child_ignores_them(signed, box, monkeypatch):
    # A signal that landed between the fork and the child's first statement would run the parent's handler in the
    # child, so the forking thread blocks them across the fork, and its mask is as it was once the child is started.
    # The child ignores them before it lets them through, and the stand-in exits if it finds otherwise.
    allow_every_call(monkeypatch)
    real_fork, real_answer = os.fork, osint._answer
    at_fork: list[set[int]] = []
    waiting: list[set[int]] = []

    def fork() -> int:
        at_fork.append(set(signal.pthread_sigmask(signal.SIG_BLOCK, [])))
        return real_fork()

    def answer(fd: int, deadline: float) -> bytes | str:
        waiting.append(set(signal.pthread_sigmask(signal.SIG_BLOCK, [])))
        return real_answer(fd, deadline)

    def ignored() -> None:
        if any(signal.getsignal(sig) != signal.SIG_IGN for sig in CHILD_IGNORES):
            os._exit(14)
        if set(CHILD_IGNORES) & set(signal.pthread_sigmask(signal.SIG_BLOCK, [])):
            os._exit(15)

    stand_in(monkeypatch, ignored)
    monkeypatch.setattr(os, "fork", fork)
    monkeypatch.setattr(osint, "_answer", answer)
    before = set(signal.pthread_sigmask(signal.SIG_BLOCK, []))
    assert not set(CHILD_IGNORES) & before
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    with knights_signal_handlers():
        result = go(box, call(), verified(signed))
    assert result.status == "done" and result.facts == 3 and result.people == 2
    assert len(at_fork) == 1 and set(CHILD_IGNORES) <= at_fork[0]
    assert waiting == [before] and set(signal.pthread_sigmask(signal.SIG_BLOCK, [])) == before


@pytest.mark.parametrize("raised", [KeyboardInterrupt, SystemExit], ids=["KeyboardInterrupt", "SystemExit"])
def test_an_interrupt_raised_in_the_bounded_child_ends_it_and_is_never_a_parser_fault(signed, box, monkeypatch, raised, outer_deadline):
    # KeyboardInterrupt and SystemExit are not faults of a parser: the child ends without an answer, and the lookup is
    # refused by the bound, with fixed words, in place of a ParseFault that would blame the parser.
    allow_every_call(monkeypatch)

    def interrupted() -> None:
        raise raised()

    stand_in(monkeypatch, interrupted)
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    assert_refused_by_the_bound(go(box, call(), verified(signed)), "short_answer")


def test_nothing_the_child_raises_runs_past_the_fork(signed, box, monkeypatch, outer_deadline):
    # Whatever the child raises, before its own handler or in it, ends the child there: a copy of the lookup never
    # unwinds through the run loop beside this process. A child that came back to this test would write to the pipe.
    allow_every_call(monkeypatch)
    parent = os.getpid()

    def raises(*args) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(osint, "_bounded_child", raises)
    seen_end, mark_end = os.pipe()
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    try:
        try:
            result = go(box, call(), verified(signed))
        finally:
            if os.getpid() != parent:
                os.write(mark_end, b"x")
                os._exit(5)
        os.close(mark_end)
        mark_end = -1
        assert os.read(seen_end, 1) == b""
    finally:
        os.close(seen_end)
        if mark_end >= 0:
            os.close(mark_end)
    assert_refused_by_the_bound(result, "short_answer")


def test_the_bounded_child_opens_no_file(signed, box, monkeypatch):
    # The child of a threaded process may find a lock another thread held at the fork, so it does the parse and one
    # pipe write alone. A child that opened a file through os.open or open() would exit here, and the lookup would be
    # refused in place of done.
    allow_every_call(monkeypatch)
    parent = os.getpid()
    real_os_open, real_open = os.open, open

    def no_file_in_child(real):
        def opened(*args, **kwargs):
            if os.getpid() != parent:
                os._exit(7)
            return real(*args, **kwargs)

        return opened

    monkeypatch.setattr(os, "open", no_file_in_child(real_os_open))
    monkeypatch.setattr("builtins.open", no_file_in_child(real_open))
    monkeypatch.setattr("io.open", no_file_in_child(real_open))
    forked = forks_seen(monkeypatch)
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    result = go(box, call(), verified(signed))
    assert result.status == "done" and result.facts == 3 and result.people == 2
    # The parse ran in a child, so the patched opens above were in place where it ran.
    assert len(forked) == 1


# Run in a fresh interpreter: the parse below runs through _bounded_facts with an audit hook that ends the forked child
# with its own code at the first file it opens or module it imports, and a finder first on the import path that ends it
# at the first module it looks for, found or not, so the parse is refused in place of answered. A fresh process holds
# only what importing knight.osint loaded, so no module an earlier test imported here can hide one the child would load.
CHILD_AUDIT = """
import json, os, pickle, sys
from knight import osint, osint_parse
name, answered, subject, kind, selectors, under, key, mode = pickle.load(sys.stdin.buffer)
parent = os.getpid()

def audit(event, args):
    if os.getpid() != parent and event in ("open", "import"):
        os._exit(7)

class NoImport:
    @staticmethod
    def find_spec(*args, **kwargs):
        if os.getpid() != parent:
            os._exit(8)
        return None

sys.addaudithook(audit)
sys.meta_path.insert(0, NoImport)
try:
    parsed = osint._bounded_facts(name, answered, subject, kind, selectors, osint_parse.Redactor(key, mode), under)
except osint.ParseBoundError:
    parsed = None
if os.getpid() == parent:
    print(json.dumps(parsed))
"""


@pytest.mark.parametrize("which", sorted(BOUNDED_PARSES))
def test_the_bounded_child_opens_no_file_and_imports_no_module_for_any_parser(which, tmp_path):
    # A reply decides which record types a DNS parse meets, and dnspython imports each type's class from disk the first
    # time it sees one. Every such class is loaded in this process before the fork, so the child of every parser,
    # mail_posture included, opens no file and takes no import lock.
    name, answered, subject, kind, selectors, under = BOUNDED_PARSES[which]
    args = pickle.dumps((name, answered(), subject, kind, selectors, under, KEY, "redact"))
    done = subprocess.run([sys.executable, "-c", CHILD_AUDIT], input=args, capture_output=True, env=childenv.child_env(tmp_path), timeout=120, check=True)
    direct = parsers.facts(name, answered(), subject, kind, selectors, osint_parse.Redactor(KEY, "redact"), under)
    assert json.loads(done.stdout) == json.loads(json.dumps(direct)), which


def test_the_bounded_child_keeps_no_descriptor_but_its_pipe(signed, box, monkeypatch, tmp_path):
    # A file lock (flock) belongs to the open file, so a child holding a copy of a locked descriptor would keep the lock
    # after this process let go of it. The child closes every descriptor it inherited but its pipe and the standard
    # three; a stand-in that still finds a locked one open exits, and the lookup would be refused in place of done.
    # One copy is numbered below the pipe, opened before it, and one is the highest number the child closes, the open
    # file limit or MAX_FD, whichever is lower, above the pipe, so both ranges the child closes are covered.
    allow_every_call(monkeypatch)
    top = os.sysconf("SC_OPEN_MAX")
    held = os.open(tmp_path / "locked", os.O_CREAT | os.O_RDWR, 0o600)
    high = -1
    try:
        fcntl.flock(held, fcntl.LOCK_EX)
        high = os.dup2(held, (min(top, osint.MAX_FD) if top > 0 else osint.MAX_FD) - 1)

        def still_open() -> None:
            for fd in (held, high):
                with contextlib.suppress(OSError):
                    os.fstat(fd)
                    os._exit(9)

        stand_in(monkeypatch, still_open)
        forked = forks_seen(monkeypatch)
        box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
        result = go(box, call(), verified(signed))
    finally:
        os.close(held)
        if high >= 0:
            os.close(high)
    assert result.status == "done" and result.facts == 3 and result.people == 2
    assert len(forked) == 1 and high > held


@pytest.mark.parametrize(("named", "closed_to"), [(4096, 4096), (2**30, "MAX_FD"), (-1, "MAX_FD")], ids=["a limit below the cap", "a limit past the cap", "no limit named"])
def test_the_bounded_child_closes_descriptors_up_to_the_open_file_limit_or_the_cap(signed, box, monkeypatch, named, closed_to):
    # Where the system has no call that closes a range at once, as on macOS, the child closes each number in turn, so
    # a very large open file limit would spend its deadline on it. It closes up to the limit the system names, and
    # never past MAX_FD, which is also where it stops when the system names none. A stand-in for os.closerange that
    # finds another upper end in the child exits, and the lookup would be refused in place of done.
    assert osint.MAX_FD == 1 << 20
    allow_every_call(monkeypatch)
    parent = os.getpid()
    want = osint.MAX_FD if closed_to == "MAX_FD" else closed_to
    real_sysconf, real_closerange = os.sysconf, os.closerange

    def sysconf(name):
        if os.getpid() != parent and name == "SC_OPEN_MAX":
            return named
        return real_sysconf(name)

    def closerange(low: int, high: int) -> None:
        if os.getpid() != parent and low != 3 and high != want:
            os._exit(23)
        real_closerange(low, high)

    monkeypatch.setattr(os, "sysconf", sysconf)
    monkeypatch.setattr(os, "closerange", closerange)
    forked = forks_seen(monkeypatch)
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    result = go(box, call(), verified(signed))
    assert result.status == "done" and result.facts == 3 and result.people == 2
    assert len(forked) == 1


def open_descriptors() -> list[str]:
    """The descriptors this process has open, as the system lists them."""
    return sorted(os.listdir("/proc/self/fd" if os.path.isdir("/proc/self/fd") else "/dev/fd"), key=int)


@pytest.mark.parametrize("act", ["answers", "writes nothing"])
def test_a_bounded_parse_leaves_this_process_the_descriptors_it_had(monkeypatch, act, outer_deadline):
    # Both ends of the pipe are this process's to close, whether the child answered or ended with nothing written: one
    # bounded parse leaves the descriptors as they were before it.
    if act == "writes nothing":
        stand_in(monkeypatch, lambda: os._exit(0))
    name, answered, subject, kind, selectors, under = BOUNDED_PARSES["crtsh"]
    before = open_descriptors()
    red = osint_parse.Redactor(KEY, "redact")
    if act == "answers":
        assert osint._bounded_facts(name, answered(), subject, kind, selectors, red, under)["facts"]
    else:
        with pytest.raises(osint.ParseBoundError):
            osint._bounded_facts(name, answered(), subject, kind, selectors, red, under)
    assert open_descriptors() == before


def test_the_bounded_child_parses_under_its_limits_with_the_collector_off(signed, box, monkeypatch):
    # The child lowers its core file, CPU and address space limits before the parse, and turns the garbage collector off
    # so that no finalizer of an object another thread left behind runs in it; this process keeps its own collector and
    # limits. A stand-in that finds any of them otherwise in the child exits, and the lookup would be refused in place
    # of done. The core file limit is often 0 already, since keystore switches core dumps off in this process for good,
    # so the child's own call to lower it is what the stand-in checks for that one.
    allow_every_call(monkeypatch)
    parent = os.getpid()
    set_in_child: list[tuple[int, tuple[int, int]]] = []
    real_setrlimit = resource.setrlimit

    def setrlimit(which: int, limits: tuple[int, int]) -> None:
        if os.getpid() != parent:
            set_in_child.append((which, tuple(limits)))
        real_setrlimit(which, limits)

    monkeypatch.setattr(resource, "setrlimit", setrlimit)
    base = osint._address_space()
    monkeypatch.setattr(osint, "_address_space", lambda: base)

    def lowered(which: int, soft: int, hard: int) -> tuple[int, int]:
        held_soft, held_hard = resource.getrlimit(which)
        hard = hard if held_hard == resource.RLIM_INFINITY else min(hard, held_hard)
        soft = soft if held_soft == resource.RLIM_INFINITY else min(soft, held_soft)
        return min(soft, hard), hard

    cpu = osint.OSINT_PARSE_CPU_SECONDS
    expected = {
        resource.RLIMIT_CORE: lowered(resource.RLIMIT_CORE, 0, 0),
        resource.RLIMIT_CPU: lowered(resource.RLIMIT_CPU, cpu, cpu + 1),
    }
    # The address space limit only where _address_space measures what the child holds (the test just above).
    if base is not None:
        limit = base + osint.OSINT_PARSE_AS_BYTES
        expected[resource.RLIMIT_AS] = lowered(resource.RLIMIT_AS, limit, limit)
    # This process's own CPU and address space limits, which the lookup leaves as they are.
    before = {which: resource.getrlimit(which) for which in (resource.RLIMIT_CPU, resource.RLIMIT_AS)}

    def under_limits() -> None:
        if gc.isenabled():
            os._exit(11)
        if any(resource.getrlimit(which) != want for which, want in expected.items()):
            os._exit(12)
        if set_in_child != list(expected.items()):
            os._exit(13)

    stand_in(monkeypatch, under_limits)
    forked = forks_seen(monkeypatch)
    assert gc.isenabled()
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    result = go(box, call(), verified(signed))
    assert result.status == "done" and result.facts == 3 and result.people == 2
    assert len(forked) == 1
    assert gc.isenabled()
    assert {which: resource.getrlimit(which) for which in before} == before
    assert set_in_child == []


@pytest.mark.parametrize("which", ["cpu", "address_space"])
def test_a_lower_soft_limit_the_child_inherits_is_kept_and_never_raised(signed, box, monkeypatch, which):
    # A soft limit below the bound, such as one an operator set with ulimit -S, already holds the parse tighter: the
    # child keeps it and lowers only the hard limit, since a soft limit raised to the bound would widen what this
    # process was allowed. The soft limit here is lowered across the fork alone, so this process runs under its own
    # limits before and after it. A stand-in that finds another limit in the child exits, and the lookup would be
    # refused in place of done.
    allow_every_call(monkeypatch)
    parent = os.getpid()
    if which == "cpu":
        rlimit = resource.RLIMIT_CPU
        monkeypatch.setattr(osint, "OSINT_PARSE_CPU_SECONDS", 10**6)
        soft, hard = 10**5, 10**6 + 1
    else:
        if sys.platform != "linux":
            pytest.skip("the child sets its address space limit only where /proc/self/statm measures what it holds, which is Linux")
        rlimit = resource.RLIMIT_AS
        base = osint._address_space()
        monkeypatch.setattr(osint, "_address_space", lambda: base)
        soft, hard = base + osint.OSINT_PARSE_AS_BYTES // 2, base + osint.OSINT_PARSE_AS_BYTES
    before = resource.getrlimit(rlimit)
    if before[1] != resource.RLIM_INFINITY:
        if before[1] <= soft:
            pytest.skip("this process's own hard limit is below the soft limit the test sets")
        hard = min(hard, before[1])
    real_fork = os.fork
    forked: list[int] = []

    def fork() -> int:
        resource.setrlimit(rlimit, (soft, before[1]))
        pid = -1
        try:
            pid = real_fork()
        finally:
            if os.getpid() == parent:
                resource.setrlimit(rlimit, before)
        if pid:
            forked.append(pid)
        return pid

    def kept() -> None:
        if resource.getrlimit(rlimit) != (soft, hard):
            os._exit(20)

    stand_in(monkeypatch, kept)
    monkeypatch.setattr(os, "fork", fork)
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    result = go(box, call(), verified(signed))
    assert result.status == "done" and result.facts == 3 and result.people == 2
    assert len(forked) == 1
    assert resource.getrlimit(rlimit) == before


def test_the_collector_is_off_before_the_child_does_anything_else(signed, box, monkeypatch):
    # A collection may run at any allocation, so the child turns the collector off before its first step: setting its
    # signals and closing the descriptors it inherited already allocate. A child that finds the collector on at either
    # exits, and the lookup would be refused in place of done.
    allow_every_call(monkeypatch)
    parent = os.getpid()

    def collector_off(real):
        def checked(*args, **kwargs):
            if os.getpid() != parent and gc.isenabled():
                os._exit(21)
            return real(*args, **kwargs)

        return checked

    monkeypatch.setattr(signal, "signal", collector_off(signal.signal))
    monkeypatch.setattr(os, "closerange", collector_off(os.closerange))
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    result = go(box, call(), verified(signed))
    assert result.status == "done" and result.facts == 3 and result.people == 2
    assert gc.isenabled()


def is_open(fd: int) -> bool:
    try:
        os.fstat(fd)
    except OSError:
        return False
    return True


def open_at_restore(monkeypatch) -> tuple[list[list[bool]], list[int]]:
    """For each time this process sets its signal mask back (SIG_SETMASK), whether each end of the pipes made from
    here on was still open at that moment; and the ends, read end first. A pending interrupt is delivered as the mask
    is restored, so an end still open then is one the interrupt can leave open."""
    parent = os.getpid()
    pipes: list[int] = []
    seen: list[list[bool]] = []
    real_pipe, real_mask = os.pipe, signal.pthread_sigmask

    def pipe() -> tuple[int, int]:
        ends = real_pipe()
        pipes.extend(ends)
        return ends

    def mask(how, signals):
        if how == signal.SIG_SETMASK and os.getpid() == parent:
            seen.append([is_open(fd) for fd in pipes])
        return real_mask(how, signals)

    monkeypatch.setattr(os, "pipe", pipe)
    monkeypatch.setattr(signal, "pthread_sigmask", mask)
    return seen, pipes


def test_the_parent_closes_its_write_end_before_it_lets_the_interrupts_through(monkeypatch):
    # An interrupt held back across the fork is delivered as the signal mask is restored, and an exception it raises
    # there skips what comes after. The parent closes its copy of the write end first, so the pipe it waits on is one
    # only the child can write, and an interrupt at that moment leaks no descriptor.
    seen, pipes = open_at_restore(monkeypatch)
    real_answer = osint._answer
    waiting: list[bool] = []

    def answer(fd: int, deadline: float):
        waiting.append(is_open(pipes[1]))
        return real_answer(fd, deadline)

    monkeypatch.setattr(osint, "_answer", answer)
    name, answered, subject, kind, selectors, under = BOUNDED_PARSES["crtsh"]
    assert osint._bounded_facts(name, answered(), subject, kind, selectors, osint_parse.Redactor(KEY, "redact"), under)["facts"]
    # The read end is open while the parent waits, and its write end closed from before the mask is restored.
    assert seen == [[True, False]]
    assert waiting == [False]


def test_a_fork_that_fails_leaves_the_signal_mask_and_the_descriptors_as_they_were(monkeypatch):
    # When the system cannot fork, the error reaches the caller as it is, the signals blocked for the fork are let
    # through again, and both ends of the pipe are closed, before the mask is restored, so an interrupt delivered then
    # leaks neither.
    seen, pipes = open_at_restore(monkeypatch)

    def no_fork() -> int:
        raise BlockingIOError("no process can be made")

    monkeypatch.setattr(os, "fork", no_fork)
    before = signal.pthread_sigmask(signal.SIG_BLOCK, [])
    name, answered, subject, kind, selectors, under = BOUNDED_PARSES["crtsh"]
    with pytest.raises(BlockingIOError):
        osint._bounded_facts(name, answered(), subject, kind, selectors, osint_parse.Redactor(KEY, "redact"), under)
    assert signal.pthread_sigmask(signal.SIG_BLOCK, []) == before
    assert len(pipes) == 2 and seen == [[False, False]]
    assert not any(is_open(fd) for fd in pipes)


def test_a_lower_hard_limit_the_child_inherits_is_kept(signed, box, monkeypatch):
    # A hard limit below the bound can only be lowered, never raised, by a process that is not root: the child keeps
    # it, and its soft limit with it, in place of asking for the bound and failing to set any limit. The lower limit
    # is set in the child alone, as it returns from the fork, since this process could not raise it again.
    allow_every_call(monkeypatch)
    real_fork = os.fork
    held = (5, 5)

    def fork() -> int:
        pid = real_fork()
        if pid == 0:
            resource.setrlimit(resource.RLIMIT_CPU, held)
        return pid

    def kept() -> None:
        if resource.getrlimit(resource.RLIMIT_CPU) != held:
            os._exit(22)

    assert osint.OSINT_PARSE_CPU_SECONDS > held[1]
    stand_in(monkeypatch, kept)
    monkeypatch.setattr(os, "fork", fork)
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    result = go(box, call(), verified(signed))
    assert result.status == "done" and result.facts == 3 and result.people == 2


def test_the_bounded_child_takes_no_lock(signed, box, monkeypatch):
    # A lock another thread held at the fork stays held in the child, where that thread does not exist, so a child that
    # asked for it would wait for ever. Here another thread holds every lock at the top of a Knight module across the
    # fork, and a stand-in exits if the child asks for a file lock; a child that took either kind would be refused, at
    # the deadline or on its exit, in place of done.
    allow_every_call(monkeypatch)
    parent = os.getpid()
    kinds = (type(threading.Lock()), type(threading.RLock()))
    found = {
        id(value): value
        for module in list(sys.modules.values())
        if getattr(module, "__name__", "").startswith("knight")
        for value in list(getattr(module, "__dict__", {}).values())
        if isinstance(value, kinds)
    }
    locks = list(found.values())
    assert sys.modules["knight.eventlog"]._lock in locks

    def no_lock_in_child(real):
        def locked(*args, **kwargs):
            if os.getpid() != parent:
                os._exit(8)
            return real(*args, **kwargs)

        return locked

    for which in ("flock", "lockf", "fcntl"):
        monkeypatch.setattr(fcntl, which, no_lock_in_child(getattr(fcntl, which)))
    taken, release = threading.Event(), threading.Event()
    real_fork = os.fork
    forked: list[int] = []

    def hold() -> None:
        for lock in locks:
            lock.acquire()
        taken.set()
        release.wait()
        for lock in reversed(locks):
            lock.release()

    def fork() -> int:
        holder = threading.Thread(target=hold, daemon=True)
        holder.start()
        assert taken.wait(30)
        pid = -1
        try:
            pid = real_fork()
        finally:
            if os.getpid() == parent:
                release.set()
                holder.join()
        if pid:
            forked.append(pid)
        return pid

    monkeypatch.setattr(os, "fork", fork)
    monkeypatch.setattr(osint, "OSINT_PARSE_WALL_SECONDS", 20.0)
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    result = go(box, call(), verified(signed))
    assert result.status == "done" and result.facts == 3 and result.people == 2
    assert len(forked) == 1


def frame_answer(length: int, body: bytes) -> bytes | str:
    """What _answer reads from a pipe that holds a header naming `length` and then `body`, its write end closed."""
    read_end, write_end = os.pipe()
    try:
        os.write(write_end, length.to_bytes(osint.FRAME_HEADER, "big") + body)
        os.close(write_end)
        write_end = -1
        return osint._answer(read_end, time.monotonic() + 60)
    finally:
        os.close(read_end)
        if write_end >= 0:
            os.close(write_end)


def test_the_childs_answer_is_read_up_to_its_size_bound_and_refused_past_it(monkeypatch, outer_deadline):
    # The parent reads at most OSINT_PARSE_ANSWER_BYTES of answer: a length past it is refused on the header, though
    # the whole body is there to read.
    monkeypatch.setattr(osint, "OSINT_PARSE_ANSWER_BYTES", 10)
    assert frame_answer(10, b"0123456789") == b"0123456789"
    assert frame_answer(11, b"0123456789a") == osint.ANSWER_PAST_CAP
    assert frame_answer(2**63, b"0123456789") == osint.ANSWER_PAST_CAP
    # A pipe that closes before the whole answer is no answer.
    assert frame_answer(10, b"012345678") == osint.ANSWER_ENDED


@pytest.mark.parametrize("written", [b"", b"\x00\x00\x00", (10).to_bytes(osint.FRAME_HEADER, "big") + b"01234"], ids=["nothing", "part of the header", "part of the answer"])
def test_a_wait_that_finds_nothing_more_to_read_ends_at_the_deadline_with_no_answer(written, outer_deadline):
    # The write end is still open, as it is while a child that blocks lives, so each wait for the pipe times out with
    # nothing to read: the parent waits again until its deadline, then gives up with no answer, and never reads a
    # pipe that holds nothing, which would block past the deadline.
    read_end, write_end = os.pipe()
    try:
        os.write(write_end, written)
        start = time.monotonic()
        assert osint._answer(read_end, start + 0.2) == osint.ANSWER_DEADLINE
        assert 0.2 <= time.monotonic() - start < 2
    finally:
        os.close(read_end)
        os.close(write_end)


def test_the_answer_bound_holds_the_largest_answer_a_redactor_and_the_facts_allow():
    # The parent reads the answer outside the bound, so the bound on its length is a few mebibytes (MiB), half of the
    # most a reply may be, far below the address space the child may use, and still twice the most a full redactor
    # writes: MAX_TOKENS tokens, each with every category of the most a redactor counts at the longest length. The
    # largest answer measured was 1.2 megabytes.
    assert osint.OSINT_PARSE_ANSWER_BYTES == 8 * 1024 * 1024
    assert osint.OSINT_PARSE_ANSWER_BYTES <= parse.MAX_INPUT // 2 < osint.OSINT_PARSE_AS_BYTES
    categories = [f"{n:02d}".ljust(osint_parse.MAX_CATEGORY, "c") for n in range(osint_parse.MAX_CATEGORIES)]
    state = {
        "counts": dict.fromkeys(categories, 1),
        "withheld": 0,
        "people": {f"person#{n:012x}": categories for n in range(osint_parse.MAX_TOKENS)},
        "over_cap": {"tokens": 0, "categories": 0},
    }
    assert len(json.dumps({"parsed": {"facts": [], "counts": {}}, "redactor": state})) < osint.OSINT_PARSE_ANSWER_BYTES // 2


def test_an_answer_past_the_size_bound_is_refused_infra_fatal(signed, box, monkeypatch):
    allow_every_call(monkeypatch)
    # The answer of a normal crt.sh reply is longer than this, so the bound alone refuses it.
    monkeypatch.setattr(osint, "OSINT_PARSE_ANSWER_BYTES", 64)
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    assert_refused_by_the_bound(go(box, call(), verified(signed)), "short_answer")


def redactor_state(**changed) -> dict:
    state = {
        "counts": {"person name": 2, "email": 1},
        "withheld": 1,
        "people": {"person#0123456789ab": ["person name", "email"], "person#ba9876543210": ["person name"]},
        "over_cap": {"tokens": 0, "categories": 0},
    }
    state.update(changed)
    return {key: value for key, value in state.items() if value is not None}


def parsed_answer(**changed) -> dict:
    return {"parsed": {"facts": [], "counts": {}}, "redactor": redactor_state(**changed)}


# Answers the parent refuses: the child writes none of them, so each is a fault in the child or a child that is not
# Knight's own, and each is refused with the fixed words of PARSE_BOUND and the short_answer code before anything of
# it reaches the redactor.
MALFORMED_ANSWERS = {
    "not JSON": b'{"parsed": ',
    "nested past the interpreter's depth": b"[" * 200_000 + b"]" * 200_000,
    "a list": [],
    "text": "parsed",
    "no shape the child writes": {"other": 1},
    "a bound code the child never writes": {"bound": "cpu_or_time"},
    "a bound code that is not text": {"bound": 1},
    "a bound code beside a key of its own": {"bound": "memory", "extra": 1},
    "parsed beside a key of its own": {**parsed_answer(), "extra": 1},
    "parsed with no redactor": {"parsed": {"facts": [], "counts": {}}},
    "parsed that is not a mapping, beside a redactor that is a number": {"parsed": [], "redactor": 5},
    "a redactor that is a number": {"parsed": {"facts": [], "counts": {}}, "redactor": 5},
    "a redactor that is empty": {"parsed": {"facts": [], "counts": {}}, "redactor": {}},
    "a redactor without over_cap": parsed_answer(over_cap=None),
    "a redactor with a key of its own": {"parsed": {"facts": [], "counts": {}}, "redactor": {**redactor_state(), "mode": "drop"}},
    "counts that is a number": parsed_answer(counts=5),
    "counts that is a list": parsed_answer(counts=[["person name", 2]]),
    "a count below 0": parsed_answer(counts={"person name": -1, "email": 1}),
    "a count that is true": parsed_answer(counts={"person name": True, "email": 1}),
    "a count that is text": parsed_answer(counts={"person name": "2", "email": 1}),
    "a count that is a fraction": parsed_answer(counts={"person name": 2.0, "email": 1}),
    "more categories than a redactor keeps": parsed_answer(counts={f"c{n}": 1 for n in range(osint_parse.MAX_CATEGORIES + 2)}, people={}),
    "a category past its length": parsed_answer(counts={"c" * (osint_parse.MAX_CATEGORY + 1): 1}, people={}),
    "withheld below 0": parsed_answer(withheld=-1),
    "withheld that is a fraction": parsed_answer(withheld=1.0),
    "withheld that is false": parsed_answer(withheld=False),
    "people that is a list": parsed_answer(people=[]),
    "a token not in the form a redactor writes, given a number": parsed_answer(people={"t": 5}),
    "a token not as the redactor writes one": parsed_answer(people={"person#0123456789AB": ["person name"]}),
    "a token with categories that are a number": parsed_answer(people={"person#0123456789ab": 5}),
    "a token with a category not counted": parsed_answer(people={"person#0123456789ab": ["phone"]}),
    "a token with a category twice": parsed_answer(people={"person#0123456789ab": ["email", "email"]}),
    "a token with a category that is a number": parsed_answer(people={"person#0123456789ab": [1]}),
    "more tokens than a redactor keeps": parsed_answer(people={f"person#{n:012x}": ["email"] for n in range(osint_parse.MAX_TOKENS + 1)}),
    "over_cap that is a number": parsed_answer(over_cap=0),
    "over_cap without categories": parsed_answer(over_cap={"tokens": 0}),
    "over_cap with a key of its own": parsed_answer(over_cap={"tokens": 0, "categories": 0, "names": 0}),
    "over_cap below 0": parsed_answer(over_cap={"tokens": -1, "categories": 0}),
    "a refusal with no field": {"refused": "the reply is not a list"},
    "a refusal that is not text": {"refused": 5, "field": False},
    "a refusal whose field is a number": {"refused": "the reply is not a list", "field": 1},
    "a refusal beside a key of its own": {"refused": "the reply is not a list", "field": False, "extra": 1},
    "not_plain that is false": {"not_plain": False},
    "a fault beside a key of its own": {"fault": "ZeroDivisionError", "extra": 1},
}


@pytest.mark.parametrize("which", sorted(MALFORMED_ANSWERS))
def test_a_malformed_answer_from_the_child_is_refused_and_leaves_the_redactor_alone(which):
    answer = MALFORMED_ANSWERS[which]
    frame = answer if type(answer) is bytes else json.dumps(answer).encode()
    red = osint_parse.Redactor(KEY, "redact")
    fresh = dict(vars(osint_parse.Redactor(KEY, "redact")))
    with pytest.raises(osint.ParseBoundError) as raised:
        osint._answered(frame, "crtsh_json_v1", red)
    assert str(raised.value) == osint.PARSE_BOUND and raised.value.code == "short_answer"
    assert vars(red) == fresh


@pytest.mark.parametrize("code", ["memory", "unset"])
def test_a_bound_code_from_the_child_is_refused_with_that_code(code):
    # The child names the bound that stopped it where only it can know: the parse ran out of memory, or a limit could
    # not be set. The parent refuses either with the fixed words of PARSE_BOUND and the child's code, and leaves the
    # redactor alone.
    red = osint_parse.Redactor(KEY, "redact")
    fresh = dict(vars(osint_parse.Redactor(KEY, "redact")))
    with pytest.raises(osint.ParseBoundError) as raised:
        osint._answered(json.dumps({"bound": code}).encode(), "crtsh_json_v1", red)
    assert str(raised.value) == osint.PARSE_BOUND and raised.value.code == code
    assert vars(red) == fresh


@pytest.mark.parametrize("field", [False, True], ids=["ParseError", "FieldError"])
def test_a_refusal_from_the_child_is_capped_and_cleaned_before_it_is_raised(field):
    # The parser's refusal is the one text the child hands back that the parent repeats, into the lookup's reasons. It
    # is held to parse.MAX_FIELD characters and cleaned of control and direction characters, as every other value in
    # the answer is held to a shape, whatever the child wrote.
    refused = "\x1b[31m‮the reply is\x00 not a list " + "x" * (4 * parse.MAX_FIELD)
    frame = json.dumps({"refused": refused, "field": field}).encode()
    with pytest.raises(parse.ParseError) as raised:
        osint._answered(frame, "crtsh_json_v1", osint_parse.Redactor(KEY, "redact"))
    said = str(raised.value)
    assert type(raised.value) is (parsers.FieldError if field else parse.ParseError)
    assert said.startswith("[31mthe reply is not a list xxx")
    assert len(said) <= parse.MAX_FIELD and not parse.CONTROL.search(said)


@pytest.mark.parametrize("parsed", [[], "facts", 5, None], ids=["a list", "text", "a number", "null"])
def test_a_result_that_is_not_a_mapping_is_refused_as_check_facts_refuses_it(parsed):
    # A parser that returned something other than a mapping of facts and counts is a fault in Knight, as before the
    # bound, where check_facts refused it: a FieldError with check_facts's own words, and the redactor left alone.
    red = osint_parse.Redactor(KEY, "redact")
    fresh = dict(vars(osint_parse.Redactor(KEY, "redact")))
    frame = json.dumps({"parsed": parsed, "redactor": redactor_state()}).encode()
    with pytest.raises(parsers.FieldError) as raised:
        osint._answered(frame, "crtsh_json_v1", red)
    assert str(raised.value) == "crtsh_json_v1 did not return exactly facts and counts"
    with pytest.raises(parsers.FieldError) as checked:
        parsers.check_facts("crtsh_json_v1", parsed)
    assert str(raised.value) == str(checked.value)
    assert vars(red) == fresh


def test_a_parser_that_returns_a_list_is_refused_facts_refused_infra_fatal(signed, box, monkeypatch):
    allow_every_call(monkeypatch)
    real = parsers.REGISTRY["crtsh_json_v1"]
    monkeypatch.setitem(parsers.REGISTRY, "crtsh_json_v1", dataclasses.replace(real, function=lambda *args, **kwargs: []))
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    result = go(box, call(), verified(signed))
    assert result.status == "failed" and result.failure_class == failure.INFRA_FATAL
    assert result.reasons == [osint.FACTS_REFUSED]
    assert result.record is None and result.facts == 0 and entries(osint.FACTS) == []


def test_the_child_checks_the_facts_against_the_declaration_before_it_answers(signed, box, monkeypatch):
    # A parser fault that returns a very large result would move the cost the bound contains into the parent, which
    # reads the answer outside it. So the child runs check_facts before it answers, and hands back only its refusal.
    allow_every_call(monkeypatch)
    real = parsers.REGISTRY["crtsh_json_v1"]
    over = parsers.MAX_FACTS + 1
    many = {"facts": [{"kind": "name"}] * over, "counts": {}}
    monkeypatch.setitem(parsers.REGISTRY, "crtsh_json_v1", dataclasses.replace(real, function=lambda *args, **kwargs: many))
    frames: list[object] = []
    real_answered = osint._answered

    def answered(frame: bytes, name: str, red: osint_parse.Redactor) -> dict:
        frames.append(json.loads(frame))
        return real_answered(frame, name, red)

    monkeypatch.setattr(osint, "_answered", answered)
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    result = go(box, call(), verified(signed))
    assert result.status == "failed" and result.failure_class == failure.INFRA_FATAL
    assert result.reasons == [osint.FACTS_REFUSED] and result.reason_code is None
    assert result.record is None and entries(osint.FACTS) == []
    assert frames == [{"refused": f"crtsh_json_v1 returned {over} facts, more than the cap of {parsers.MAX_FACTS}", "field": True}]


def test_the_parent_still_checks_the_facts_it_read_from_the_child(signed, box, monkeypatch):
    # The parent's own check_facts stays as the second net: an answer whose facts break the declaration, which the
    # child would have refused, is refused facts_refused all the same.
    allow_every_call(monkeypatch)
    monkeypatch.setattr(osint, "_child_parse", lambda *args: {"parsed": {"facts": [{"kind": "bogus"}], "counts": {}}, "redactor": redactor_state()})
    forked = forks_seen(monkeypatch)
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    result = go(box, call(), verified(signed))
    assert len(forked) == 1
    assert result.status == "failed" and result.failure_class == failure.INFRA_FATAL
    assert result.reasons == [osint.FACTS_REFUSED]
    assert result.record is None and entries(osint.FACTS) == []


class Text(str):
    """Text of a type of its own, which JSON writes as plain text."""


class Number(int):
    """A whole number of a type of its own, which JSON writes as a plain number."""


# Results holding a value that is not plain JSON. JSON writes some of them without a word, as another value (a number
# key as text, a tuple as a list, a subclass as its base), and refuses others; either way only the child's own check
# can name them, and it does before the answer is written.
NOT_PLAIN_RESULTS = {
    "a key that is a number": {"facts": [{1: "example.com"}], "counts": {}},
    "a key that is None": {"facts": [], "counts": {None: 1}},
    "a key that is text of a type of its own": {"facts": [{Text("kind"): "name"}], "counts": {}},
    "a value that is a tuple": {"facts": [{"kind": ("name",)}], "counts": {}},
    "a value that is a set": {"facts": [], "counts": {"names": {1}}},
    "a list item that is a tuple": {"facts": [("name", "example.com")], "counts": {}},
    "a list item that is bytes": {"facts": [b"name"], "counts": {}},
    "a value that is a number of a type of its own": {"facts": [], "counts": {"names": Number(1)}},
    "a value that is text of a type of its own": {"facts": [{"kind": Text("name")}], "counts": {}},
    "a result that is text of a type of its own": Text("facts"),
}


@pytest.mark.parametrize("which", sorted(NOT_PLAIN_RESULTS))
def test_a_result_that_is_not_plain_json_is_refused_as_a_field_error_and_never_as_the_bound(monkeypatch, which):
    # The parser's result crosses the pipe as JSON, which would change such a value or refuse it. The child refuses it
    # first, and the parent raises the FieldError of a value that is not plain JSON, a fault in Knight as check_facts
    # would find it, never the bound's refusal and never a result JSON changed on the way.
    real = parsers.REGISTRY["crtsh_json_v1"]
    result = NOT_PLAIN_RESULTS[which]
    monkeypatch.setitem(parsers.REGISTRY, "crtsh_json_v1", dataclasses.replace(real, function=lambda *args, **kwargs: result))
    forked = forks_seen(monkeypatch)
    name, answered, subject, kind, selectors, under = BOUNDED_PARSES["crtsh"]
    red = osint_parse.Redactor(KEY, "redact")
    fresh = dict(vars(osint_parse.Redactor(KEY, "redact")))
    with pytest.raises(parsers.FieldError) as raised:
        osint._bounded_facts(name, answered(), subject, kind, selectors, red, under)
    assert str(raised.value) == "crtsh_json_v1 returned a value that is not plain JSON"
    assert len(forked) == 1 and vars(red) == fresh


def test_the_largest_redactor_state_the_child_can_hand_back_is_read():
    # Each cap at its edge: every category a redactor keeps and OTHER, a category at its longest, every token, each
    # with every category; and the types are a Redactor's own, a Counter and sets.
    categories = [f"c{n}" for n in range(osint_parse.MAX_CATEGORIES - 1)] + ["c" * osint_parse.MAX_CATEGORY, osint_parse.OTHER]
    assert len(set(categories)) == osint_parse.MAX_CATEGORIES + 1
    people = {f"person#{n:012x}": categories for n in range(osint_parse.MAX_TOKENS)}
    answer = parsed_answer(counts=dict.fromkeys(categories, 0), withheld=0, people=people, over_cap={"tokens": 3, "categories": 4})
    answer["parsed"] = {"facts": [{"kind": "name"}], "counts": {"names": 1}}
    red = osint_parse.Redactor(KEY, "redact")
    assert osint._answered(json.dumps(answer).encode(), "crtsh_json_v1", red) == answer["parsed"]
    assert type(red.counts) is collections.Counter and red.counts == dict.fromkeys(categories, 0)
    assert red.withheld == 0 and red.over_cap == {"tokens": 3, "categories": 4}
    assert red.people == {token: set(categories) for token in people}


@pytest.mark.parametrize(("fault", "named"), [("ZeroDivisionError", "ZeroDivisionError"), ("planted reply text", "an exception"), (5, "an exception"), ("E" * 65, "an exception")])
def test_a_fault_answer_names_only_an_exception_type(fault, named):
    red = osint_parse.Redactor(KEY, "redact")
    with pytest.raises(osint.ParseFault) as raised:
        osint._answered(json.dumps({"fault": fault}).encode(), "crtsh_json_v1", red)
    assert str(raised.value) == f"the osint parser crtsh_json_v1 raised {named} in its bounded child"


def test_a_child_that_hands_back_a_malformed_redactor_is_refused_infra_fatal(signed, box, monkeypatch):
    # The parent reads the answer as the child writes it, whatever wrote it: one whose counts are not a mapping is
    # refused with fixed words, infra_fatal and uncounted, and never surfaces as the TypeError of reading it.
    allow_every_call(monkeypatch)
    monkeypatch.setattr(osint, "_child_parse", lambda *args: parsed_answer(counts=5))
    forked = forks_seen(monkeypatch)
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    assert_refused_by_the_bound(go(box, call(), verified(signed)), "short_answer")
    assert len(forked) == 1


def test_the_osint_facts_entry_carries_the_parse_time_in_milliseconds(signed, box, monkeypatch):
    # The query entries are written before the parse, so the time of the parse goes in the facts entry written after
    # it, as a whole number of milliseconds. The monotonic clock stands still but for the 1.234 seconds the bounded
    # parse moves it on, so the entry's figure is known exactly and no real time is measured.
    allow_every_call(monkeypatch)
    clock = [1000.0]
    real = osint._bounded_facts

    def parse_takes_its_time(*args, **kwargs):
        clock[0] += 1.234
        return real(*args, **kwargs)

    monkeypatch.setattr(time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(osint, "_bounded_facts", parse_takes_its_time)
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    result = go(box, call(), verified(signed))
    assert result.status == "done" and result.facts == 3
    (entry,) = entries(osint.FACTS)
    assert type(entry["parse_ms"]) is int and entry["parse_ms"] == 1234
    assert all("parse_ms" not in q for q in entries(osint.QUERY))


@needs_opa
def test_halt_stops_the_lookup_before_the_fetch(signed, box, idle_daemons):
    audit.halt("lab-001", "test", "tester")
    result = go(box, call(), verified(signed))
    assert result.status == "refused" and box.cmds == []


def _only_the_chain_says_halted():
    audit.halt("lab-001", "test", "tester")
    audit.halt_path("lab-001").unlink()
    assert not audit.halted("lab-001")
    return [e for e in audit.read("lab-001") if e["kind"] == "halt"][-1]


@needs_opa
def test_a_halt_only_the_chain_shows_refuses_a_lookup_until_a_resume_lifts_it(signed, box, idle_daemons):
    # The twin of the run loop's test: this lane writes its own start, and asked the halt file alone.
    path, public = signed
    halt = _only_the_chain_says_halted()
    result = go(box, call(), verified(signed), public_key=public)
    assert result.status == "refused" and result.reasons == [audit.standing(audit.entries("lab-001"))]
    assert f"audit chain entry {halt['seq']} is a halt no resume has lifted" in result.reasons[0]
    assert box.cmds == [] and box.guards == [] and entries("call_started") == []
    # It only follows the stop, so nothing counts it toward a pause.
    assert entries(osint.QUERY)[-1]["run_stopped"] is True
    audit.resume("lab-001", verified(signed)["operator"], path.parent / "op.key", public, verified_scope=verified(signed))
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    assert go(box, call(), verified(signed), public_key=public).status == "done"


@needs_opa
def test_a_halt_whose_file_is_lost_while_a_lookup_prepares_refuses_its_start_under_the_lock(signed, box, idle_daemons, monkeypatch):
    # The lane's first read of the chain is over. The start is refused by the chain it is about to follow.
    real = audit.append

    def append(engagement, kind, *args, **kwargs):
        if kind == audit.CALL_STARTED and not [e for e in audit.read(engagement) if e["kind"] == "halt"]:
            _only_the_chain_says_halted()
        return real(engagement, kind, *args, **kwargs)

    monkeypatch.setattr(audit, "append", append)
    result = go(box, call(), verified(signed))
    assert result.status == "refused" and "is a halt no resume has lifted" in result.reasons[0]
    assert box.cmds == [] and entries("call_started") == [] and entries(osint.QUERY)[-1]["run_stopped"] is True


@needs_opa
def test_a_halt_with_its_file_while_a_lookup_prepares_is_refused_in_the_kill_switchs_words(signed, box, idle_daemons, monkeypatch):
    real = audit.append

    def append(engagement, kind, *args, **kwargs):
        if kind == audit.CALL_STARTED and not audit.halted(engagement):
            audit.halt(engagement, "test", "tester")
        return real(engagement, kind, *args, **kwargs)

    monkeypatch.setattr(audit, "append", append)
    result = go(box, call(), verified(signed))
    assert result.reasons == ["engagement halted by kill switch before the fetch started"] and box.cmds == []


# The test below failed before its fix.


@needs_opa
def test_a_paused_run_id_is_refused_by_the_osint_lane_in_a_new_process_until_acknowledged(signed, box):
    # GA-255 held only in run.execute: a lookup under a paused run id, sent from a new process with a fresh run
    # credential, reached its source. The lane reads the verified chain now, before anything is resolved or sent.
    path, public = signed
    audit.append("lab-001", "injection_suspected", {"run_ids": ["r1"], "threshold": 3, "refusals": []})
    result = go(box, call(), verified(signed), public_key=public)
    assert result.status == "refused" and "run r1 is paused" in result.reasons[0]
    assert "knight audit acknowledge lab-001 --run-id r1" in result.reasons[0]
    assert box.cmds == [] and box.guards == [] and "resolved" not in box.__dict__
    # It only follows the pause, so neither a renewal nor the dispatcher counts it again.
    q = entries(osint.QUERY)[-1]
    assert q["run_stopped"] is True and q["subject"] == "example.com" and result.gate_refused is False
    # A subject the scope does not list is still withheld from the chain, and the lookup is not counted as withheld.
    result = go(box, call(kind="organization", subject="Jane Doe"), verified(signed), public_key=public)
    assert result.status == "refused" and "run r1 is paused" in result.reasons[0] and result.withheld is False
    assert entries(osint.QUERY)[-1]["subject"] == osint.WITHHELD and "Jane" not in chain_text()
    # A revocation pauses every run id its credential served.
    audit.append("lab-001", "credential_revoke", {"run_id": "r3,r4", "token_id": "abcdefgh", "reason": "1 refused calls since the last renewal"})
    assert "run r4 is paused" in go(box, call(run_id="r4"), verified(signed), public_key=public).reasons[0]
    audit.acknowledge("lab-001", "r1", verified(signed)["operator"], path.parent / "op.key", public, verified_scope=verified(signed))
    # Without the operator's key no acknowledgement can count, so the pause holds.
    assert "run r1 is paused" in go(box, call(), verified(signed)).reasons[0]
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    assert go(box, call(), verified(signed), public_key=public).status == "done"


@needs_opa
def test_list_reads_only_records_the_chain_vouches_for(signed, box):
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    result = go(box, call(), verified(signed))
    stray = result.record.parent / "20990101T000000000000Z-crtsh.json"
    stray.write_text(json.dumps({"facts": [{"kind": "name", "value": "planted.example.com", "candidate": True, "provenance": {"source": "crtsh"}}]}))
    assert "planted.example.com" not in json.dumps(osint.summary("lab-001"))
    sealed.write(result.record, sealed.raw(result.record).replace(b"mail.example.com", b"evil.example.net"))
    with pytest.raises(osint.OsintError, match="does not match the hash"):
        osint.summary("lab-001")


def plant_osint(record, raw: bytes | None = None, name: str = "20990101T000000000000Z-crtsh.json", **entry) -> None:
    """Write an OSINT facts record and a chain entry that vouches for it, as someone holding $KNIGHT_HOME could."""
    raw = json.dumps(record).encode() if raw is None else raw
    folder = osint.engagement_dir("lab-001") / "records"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / name).write_bytes(sealed.blob("lab-001", records.FACTS, raw))
    digest = run.store_evidence("lab-001", raw)
    audit.append("lab-001", osint.FACTS, {
        "run_id": "r1", "source": "crtsh", "subject_kind": "domain", "subject": "example.com", "record": name,
        "record_sha256": digest, "evidence_sha256": digest, "facts": 0, "candidates": 0, "people": 0, **entry,
    })


def osint_record(**changes) -> dict:
    return {"engagement": "lab-001", "run_id": "r1", "source": "crtsh", "subject_kind": "domain", "subject": "example.com",
            "facts": [{"kind": "name", "value": "planted.example.com", "candidate": True, "provenance": {"source": "crtsh"}}],
            "people": {"people_by_category": {}}, **changes}


def test_an_osint_record_from_another_engagement_is_refused():
    plant_osint(osint_record(engagement="other-engagement"))
    with pytest.raises(osint.OsintError, match="belongs to another engagement"):
        osint.records("lab-001")


def test_an_osint_record_that_is_not_json_is_refused_and_never_crashes(capsys):
    plant_osint({}, raw=b"\xff not json")
    with pytest.raises(osint.OsintError, match="is not a JSON document"):
        osint.records("lab-001")
    assert cli.main(["osint", "list", "lab-001"]) == 2
    assert "is not a JSON document" in capsys.readouterr().err


@pytest.mark.parametrize("raw", [b"[]", b'"text"', b"null"])
def test_an_osint_record_that_is_json_but_not_a_mapping_is_refused_and_never_crashes(capsys, raw):
    plant_osint({}, raw=raw)
    with pytest.raises(osint.OsintError, match="is not a JSON mapping"):
        osint.records("lab-001")
    assert cli.main(["osint", "list", "lab-001"]) == 2
    assert "is not a JSON mapping" in capsys.readouterr().err


def test_an_osint_chain_entry_naming_a_record_outside_the_records_folder_is_refused_before_any_read(monkeypatch):
    plant_osint(osint_record(), name="../escape.json")
    assert (osint.engagement_dir("lab-001") / "escape.json").exists()
    read = Path.read_bytes
    outside = []

    def watched(path):
        if path.name == "escape.json":
            outside.append(path)
        return read(path)

    monkeypatch.setattr(Path, "read_bytes", watched)
    with pytest.raises(osint.OsintError, match="names no usable record"):
        osint.records("lab-001")
    assert outside == []


@pytest.mark.parametrize("field, value", [("run_id", "r2"), ("source", "rdap")])
def test_an_osint_record_whose_run_or_source_disagrees_with_its_chain_entry_is_refused(field, value):
    plant_osint(osint_record(**{field: value}))
    with pytest.raises(osint.OsintError, match="its run or source differs"):
        osint.records("lab-001")
    assert cli.main(["osint", "list", "lab-001"]) == 2


def test_an_osint_record_whose_chain_entry_names_other_evidence_is_refused(capsys):
    # The record's hash matches, but the entry names another evidence hash, so the chain vouches for evidence
    # that is not this record.
    plant_osint(osint_record(), evidence_sha256="0" * 64)
    with pytest.raises(osint.OsintError, match="names evidence that is not the record"):
        osint.records("lab-001")
    assert cli.main(["osint", "list", "lab-001"]) == 2
    assert "names evidence that is not the record" in capsys.readouterr().err


def test_osint_facts_at_a_head_ignore_later_records():
    plant_osint(osint_record())
    head, _ = records.counted("lab-001")
    later = osint_record(facts=[{"kind": "name", "value": "later.example.com", "candidate": True, "provenance": {"source": "crtsh"}}])
    plant_osint(later, name="20990102T000000000000Z-crtsh.json")
    # A broken record after the head is never read at the head.
    plant_osint(osint_record(), raw=b"\xff not json", name="20990103T000000000000Z-crtsh.json")
    at = records.open("lab-001").vouched_osint(upto=head["seq"])
    assert [r["seq"] for r in at] == [head["seq"]] and at[0]["facts"][0]["value"] == "planted.example.com"
    with pytest.raises(records.RecordError, match="is not a JSON document"):
        records.open("lab-001").vouched_osint()
    with pytest.raises(records.RecordError, match="has no entry 9999"):
        records.open("lab-001").vouched_osint(upto=9999)


@needs_opa
def test_cli_lists_candidates_and_queries(signed, box, capsys):
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    go(box, call(), verified(signed))
    assert cli.main(["osint", "list", "lab-001"]) == 0
    out = capsys.readouterr().out
    assert "never targets" in out and "mail.example.com" in out
    assert cli.main(["osint", "queries", "lab-001", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["source"] == "crtsh"
    assert_clean(out)


def test_cli_refuses_an_engagement_with_no_chain(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path))
    assert cli.main(["osint", "list", "nothing"]) == 2
    assert "no audit chain" in capsys.readouterr().err


@pytest.mark.parametrize("bad", [
    {"lane": "scout"},
    {"run_id": "../x"},
    {"subject": ""},
    {"target": "juice-shop.lab.test"},
])
def test_malformed_calls_are_refused_before_anything_runs(bad):
    with pytest.raises(osint.OsintError):
        osint.execute({**call(), **bad}, {})


@needs_opa
@pytest.mark.parametrize("subject", ["198.51.100.1/24", "not a range"])
def test_ranges_must_be_written_at_their_network_address(signed, box, subject):
    result = go(box, call(tool="rdap", kind="ip_range", subject=subject), verified(signed))
    assert result.status == "refused" and box.cmds == []


# --- catalog, profiles, schema and repository checks -------------------------------------


def test_osint_profiles_are_built_from_the_osint_folder_and_take_no_input():
    for tool in ("crtsh", "rdap", "mail_posture"):
        prof = profile.load("osint", tool)
        assert prof.data["build"] == "osint" and prof.tool_class == "recon"
        with pytest.raises(profile.ProfileError):
            prof.argv({"mode": "evil"}, {})


def test_every_osint_source_lists_its_endpoints_rate_and_what_it_sees():
    from knight import tools

    for tool in ("crtsh", "rdap", "mail_posture"):
        src = osint.source(tool)
        assert src["endpoints"] and src["sees"] and osint.interval_seconds(src) >= 1
    assert osint.interval_seconds(osint.source("crtsh")) == 12
    with pytest.raises(osint.OsintError):
        osint.source("nmap")
    assert all(t.get("lanes") != ["osint"] or "osint" in t for t in tools.catalog().values())


def test_every_url_an_osint_source_can_reach_is_https_on_443():
    # The osint guard opens TCP 443 and nothing else, so a source URL on another port or scheme would be refused
    # at every call. This holds the data the URLs come from: the catalog endpoints, the bundled RDAP bootstrap
    # files and the resolvers in config/knight.toml. A bootstrap refresh or a resolver edit that broke it fails here.
    import urllib.parse

    from knight import authorize

    crtsh = [f"https://{e}/" for e in osint.source("crtsh")["endpoints"]]
    registries = set(osint.source("rdap")["endpoints"])
    rdap = sorted(b for b in osint.rdap_bases() if urllib.parse.urlsplit(b).hostname in registries)
    resolvers = set(osint.source("mail_posture")["endpoints"])
    mail = [r for r in authorize.resolvers() if urllib.parse.urlsplit(r).hostname in resolvers]
    assert crtsh and rdap and mail
    assert {urllib.parse.urlsplit(b).hostname for b in rdap} == registries
    for url in crtsh + rdap + mail:
        parts = urllib.parse.urlsplit(url)
        assert parts.scheme == "https" and parts.port in (None, 443), url


def test_the_example_scope_lists_osint_subjects_and_the_schema_refuses_a_person_list():
    doc = yaml.safe_load(EXAMPLE.read_text())
    assert check_scope(doc) == []
    bad = json.loads(json.dumps(doc))
    bad["scope"]["osint"]["subjects"]["people"] = ["Jane Doe"]
    assert any("unknown field 'people'" in p for p in check_scope(bad))
    bad = json.loads(json.dumps(doc))
    del bad["scope"]["osint"]["third_party_lookups"]
    assert any("third_party_lookups" in p for p in check_scope(bad))
    bad = json.loads(json.dumps(doc))
    bad["scope"]["osint"]["personal_data"] = "keep"
    assert check_scope(bad)


def test_repo_check_refuses_a_malformed_osint_source():
    import sys

    sys.path.insert(0, str(ROOT / "scripts"))
    import check_repo

    good = {"lanes": ["osint"], "class": "recon", "osint": {"subject_kinds": ["domain"], "endpoints": ["crt.sh"], "offline": False, "egress_port": 443, "rate": {"requests": 1, "per_seconds": 1}, "sees": "the domain", "parser": "crtsh_json_v1"}}
    errors: list[str] = []
    check_repo.check_osint_source(errors, "ok", good)
    assert errors == []
    for change in (
        {"lanes": ["osint", "scout"]},
        {"class": "exploit"},
        {"osint": {**good["osint"], "subject_kinds": ["person"]}},
        {"osint": {**good["osint"], "endpoints": ["CRT.SH"]}},
        {"osint": {**good["osint"], "endpoints": []}},
        {"osint": {**good["osint"], "rate": {"requests": 0, "per_seconds": 1}}},
        {"osint": {**good["osint"], "sees": ""}},
        {"osint": {**good["osint"], "offline": "no"}},
        {"osint": {k: v for k, v in good["osint"].items() if k != "sees"}},
        {"osint": {**good["osint"], "egress_port": 8443}},
        {"osint": {**good["osint"], "offline": True, "endpoints": []}},
        # The parser that reads the source's replies is named, as a parser name.
        {"osint": {k: v for k, v in good["osint"].items() if k != "parser"}},
        {"osint": {**good["osint"], "parser": 3}},
        {"osint": {**good["osint"], "parser": "CRTSH"}},
    ):
        errors = []
        check_repo.check_osint_source(errors, "bad", {**good, **change})
        assert errors, change


# --- The port an osint call is judged on ----------------------------------------
# Each test below failed before its fix.


def test_mail_posture_reaches_only_the_resolvers_knight_ships():
    # knight.toml may name only a resolver resolvers.toml ships, so a catalog endpoint beyond those
    # (OpenDNS, removed on 2026-10-30) could never be chosen and only widened the egress allowlist.
    import urllib.parse

    from knight import authorize

    catalog = yaml.safe_load((ROOT / "catalog" / "tools.yaml").read_text())["catalog"]["tools"]
    shipped = {urllib.parse.urlsplit(u).hostname for u in authorize.shipped_resolvers()}
    assert set(catalog["mail_posture"]["osint"]["endpoints"]) == shipped


def test_an_osint_source_is_reached_on_443():
    # The gate reads the port of an online source from the catalog, so the repository check holds every online
    # source to 443, the one port the egress guard opens, and an offline source, which reaches nothing, to none.
    import sys

    sys.path.insert(0, str(ROOT / "scripts"))
    import check_repo

    catalog = yaml.safe_load((ROOT / "catalog" / "tools.yaml").read_text())["catalog"]["tools"]
    # A program of another maker is no source: its ports stand in its services' rows (tests/test_services.py).
    online = {n: t for n, t in catalog.items() if "osint" in t and "program" not in t["osint"] and not t["osint"]["offline"]}
    assert online and all(t["osint"].get("egress_port") == 443 for t in online.values())
    for name, t in online.items():
        errors: list[str] = []
        check_repo.check_osint_source(errors, name, t)
        assert errors == [], errors
        missing = {**t, "osint": {k: v for k, v in t["osint"].items() if k != "egress_port"}}
        errors = []
        check_repo.check_osint_source(errors, name, missing)
        assert any("egress_port" in e for e in errors), errors
    offline = {"lanes": ["osint"], "class": "recon", "osint": {"subject_kinds": ["ip_range"], "endpoints": [], "offline": True, "rate": {"requests": 1, "per_seconds": 1}, "sees": "nothing; it reads a bundled file", "parser": "rdap_json_v1"}}
    errors = []
    check_repo.check_osint_source(errors, "ranges", offline)
    assert errors == [], errors
    errors = []
    check_repo.check_osint_source(errors, "ranges", {**offline, "osint": {**offline["osint"], "egress_port": 443}})
    assert any("egress_port" in e for e in errors), errors


@needs_opa
def test_every_lookup_hands_the_gate_the_port_its_guard_opens(signed, box, monkeypatch):
    # The gate judges an osint call on the port the guard opens. Both asks of a lookup and both asks of its
    # redirect hop carry 443, filled by the harness from the catalog and never taken from the caller.
    real = osint.gate.ask
    seen: list[dict] = []

    def asked(c, scope):
        seen.append(dict(c))
        return real(c, scope)

    monkeypatch.setattr(osint.gate, "ask", asked)
    box.outputs = [envelope("ip 198.51.100.0/24", b"", status=302, location="https://rdap.db.ripe.net/ip/198.51.100.0/24"), envelope("ip 198.51.100.0/24", fixture("rdap_ip_example.json"))]
    result = go(box, call(tool="rdap", kind="ip_range", subject="198.51.100.0/24"), verified(signed))
    assert result.status == "done", result.reasons
    assert [c["destination"] for c in seen] == ["rdap.arin.net", "rdap.arin.net", "rdap.db.ripe.net", "rdap.db.ripe.net"]
    assert [c.get("egress_port") for c in seen] == [443] * 4
    assert all("resolved_address" not in c for c in seen)
    assert all("egress_port" not in q for q in entries(osint.QUERY))


# Each test below pins behavior this slice must keep.


def test_a_caller_cannot_choose_the_port_of_an_osint_call(signed, box):
    # The harness fills the port from the catalog; a call that brings its own is refused before anything else.
    with pytest.raises(osint.OsintError, match="'egress_port' is not one of them"):
        go(box, {**call(), "egress_port": 443}, verified(signed))
    assert box.cmds == [] and box.guards == []


# --- a first round of fixes --------------------------------------------------------------
# Each test below failed before its fix.


@needs_opa
@pytest.mark.parametrize("kind,subject", [
    ("hostname", "jane.doe@mail.example"),
    ("hostname", "Jane Doe.example.com"),
    ("hostname", "jane_doe.example.com"),
    ("domain", "jane.doe@example.com"),
    ("asn", "Jane Doe"),
])
def test_a_person_shaped_subject_never_reaches_the_chain(signed, box, kind, subject):
    result = go(box, call(kind=kind, subject=subject), verified(signed))
    assert result.status == "refused" and box.cmds == [] and result.reasons == [osint.WITHHELD_REASON]
    q = entries(osint.QUERY)[-1]
    assert q["subject"] == osint.WITHHELD and q["reasons"] == [osint.WITHHELD_REASON]
    assert "jane" not in chain_text().lower()


@pytest.mark.parametrize("kind,subject", [("hostname", "jane.doe@mail.example"), ("hostname", "Jane Doe.example.com"), ("domain", "a..example.com"), ("asn", "64500x")])
def test_subjects_of_the_wrong_shape_are_refused_before_anything_is_recorded(kind, subject):
    with pytest.raises(osint.OsintError):
        osint.canonical_subject(kind, subject)


@needs_opa
@pytest.mark.parametrize("subject", ["CORP\\jdoe", 'Jane "JJ" Doe', "Jane\tDoe"])
def test_escaped_spellings_of_a_withheld_subject_never_reach_the_chain(signed, box, subject):
    result = go(box, call(kind="organization", subject=subject), verified(signed))
    assert result.status == "refused"
    text = chain_text()
    assert "jdoe" not in text and "JJ" not in text and "Jane" not in text
    assert entries(osint.QUERY)[-1]["reasons"] == [osint.WITHHELD_REASON]


@needs_opa
def test_a_caller_written_source_or_kind_is_withheld_too(signed, box):
    go(box, {**call(), "tool": "Jane Doe"}, verified(signed))
    go(box, {**call(), "subject_kind": "Jane Doe", "subject": "example.com"}, verified(signed))
    assert "Jane" not in chain_text()
    assert [q["source"] for q in entries(osint.QUERY)] == [osint.WITHHELD, "crtsh"]
    assert entries(osint.QUERY)[1]["subject_kind"] == osint.WITHHELD


def _card(fn, kind=None):
    props = [["version", {}, "text", "4.0"], ["fn", {}, "text", fn]]
    if kind:
        props.append(["kind", {}, "text", kind])
    return ["vcard", props]


def _rdap(doc, kind="domain", subject="example.com"):
    red = osint_parse.Redactor(KEY, "redact")
    out = osint_parse.rdap_json_v1(json.dumps(doc).encode(), subject, kind, red)
    return out, red, dumped(out) + dumped(red.summary())


def test_rdap_keeps_only_registered_roles():
    doc = {"objectClassName": "domain", "ldhName": "example.com", "entities": [{"roles": ["Jane Doe jane.doe@example.org", "technical"], "vcardArray": _card("x")}]}
    out, _, text = _rdap(doc)
    assert "jane.doe@example.org" not in text and "Jane Doe" not in text
    assert out["facts"][0]["contacts"][0]["roles"] == ["technical"] and out["counts"]["unknown_roles"] == 1


def test_an_entity_is_the_registrar_only_when_that_is_its_one_role():
    doc = {"objectClassName": "domain", "ldhName": "example.com", "entities": [{"roles": ["registrant", "registrar"], "vcardArray": _card("Jane Doe")}]}
    out, red, text = _rdap(doc)
    assert "Jane Doe" not in text and out["facts"][0]["registrar"] is None
    assert red.counts["registrant/registrar name"] == 1


@pytest.mark.parametrize("name", ["Jane Doe", "Jane.Doe", "jane-doe"])
def test_a_network_name_or_handle_never_keeps_a_person_name(name):
    doc = {"objectClassName": "ip network", "startAddress": "198.51.100.0", "endAddress": "198.51.100.255", "name": name, "handle": name, "type": name}
    out, _, text = _rdap(doc, "ip_range", "198.51.100.0/24")
    net = out["facts"][0]
    assert net["name"] is None and net["handle"] is None and net["type"] is None and name not in text


@pytest.mark.parametrize("handle,kept", [
    ("NET-198-51-100-0-1", "NET-198-51-100-0-1"),
    ("NET6-2001-DB8-1", "NET6-2001-DB8-1"),
    ("198.51.100.0 - 198.51.100.255", "198.51.100.0 - 198.51.100.255"),
    ("198.51.100.0/24", "198.51.100.0/24"),
])
def test_registry_handles_and_types_are_kept(handle, kept):
    doc = {"objectClassName": "ip network", "startAddress": "198.51.100.0", "endAddress": "198.51.100.255", "handle": handle, "type": "Direct Allocation"}
    net = _rdap(doc, "ip_range", "198.51.100.0/24")[0]["facts"][0]
    assert (net["handle"], net["type"], net["people"]) == (kept, "DIRECT ALLOCATION", [])


def test_a_network_name_is_kept_only_when_it_is_the_owner_already_kept():
    doc = json.loads(fixture("rdap_ip_example.json"))
    doc["name"] = "EXAMPLE HOSTING"
    net = _rdap(doc, "ip_range", "198.51.100.0/24")[0]["facts"][0]
    assert net["owner"] == "Example Hosting" and net["name"] == "EXAMPLE HOSTING"
    doc["name"] = "EXAMPLE-NET"
    net, red, _ = _rdap(doc, "ip_range", "198.51.100.0/24")
    assert net["facts"][0]["name"] is None and red.counts["network name"] == 1


@pytest.mark.parametrize("value", ["JANE-DOE", "JANE.DOE", "JDOE1", "jdoe1"])
def test_a_person_name_in_capitals_or_with_a_digit_is_tokenized(value):
    doc = {"objectClassName": "ip network", "startAddress": "198.51.100.0", "endAddress": "198.51.100.255", "name": value, "handle": value}
    out, red, text = _rdap(doc, "ip_range", "198.51.100.0/24")
    net = out["facts"][0]
    assert net["name"] is None and net["handle"] is None and value not in text
    assert {p["category"] for p in net["people"]} == {"network name", "network handle"}


class _Drip:
    """A reply that sends one byte every 0.2 seconds, as a hostile source can, under any socket timeout."""

    status = 200

    def __init__(self, blocking=None):
        self.left = 50
        self.blocking = blocking

    def getheader(self, name):
        return None

    def _byte(self):
        if self.blocking is not None:
            # Blocks until the watchdog shuts the socket down, the way a real read does.
            self.blocking.wait(10)
            raise OSError("socket shut down")
        import time

        time.sleep(0.2)
        self.left -= 1
        return b"[" if self.left >= 0 else b""

    def read(self, n=-1):
        out = b""
        while len(out) < n and (b := self._byte()):
            out += b
        return out

    def read1(self, n=-1):
        return self._byte()


def _dripping(monkeypatch, blocking=None):
    f = fetcher()
    reply = _Drip(blocking)

    class Conn:
        def __init__(self, host, address, context, deadline=None):
            self.sock = type("S", (), {"shutdown": lambda s, how: blocking.set() if blocking else None})()

        def connect(self):
            self.raw = self.sock

        def request(self, *a, **k):
            pass

        def getresponse(self):
            return reply

        def close(self):
            pass

    monkeypatch.setattr(f, "Pinned", Conn)
    monkeypatch.setattr(f, "DEADLINE_SECONDS", 0.5)
    return f


@pytest.mark.parametrize("blocking", [False, True])
def test_the_fetcher_cuts_a_dripping_reply_off_at_its_deadline_and_keeps_what_arrived(monkeypatch, blocking):
    import threading
    import time

    f = _dripping(monkeypatch, threading.Event() if blocking else None)
    started = time.monotonic()
    out = f.ask("crt.sh", PUBLIC, f.questions("crtsh", "/", "domain", "example.com", [])[0], None)
    assert time.monotonic() - started < 2
    assert out["status"] == 200 and "took longer than" in out["error"]
    assert out["response_bytes"] == len(base64.b64decode(out["body_b64"])) and (blocking or out["response_bytes"] >= 1)


@needs_opa
def test_a_cut_off_fetch_is_recorded_as_sent_and_the_rate_still_holds(signed, box, monkeypatch, frozen):
    def killed(cmd, name, timeout, **_):
        box.cmds.append(cmd)
        raise osint.run.RunError("tool did not finish in 300 seconds and was killed")

    monkeypatch.setattr(osint.container, "_container", killed)
    result = go(box, call(), verified(signed), now=frozen)
    q = entries(osint.QUERY)[-1]
    assert result.status == "failed" and q["sent"] is True
    box.outputs = [envelope("certificates for %.example.com", b"[]")]
    monkeypatch.setattr(osint.container, "_container", box.container)
    go(box, call(run_id="r2"), verified(signed), now=frozen)
    assert box.sleeps == [12.0]


def seconds_before_the_window_end(doc, seconds):
    """The lookup's clock, `seconds` before the scope's window ends."""
    from datetime import datetime, timedelta

    end = datetime.fromisoformat(str(doc["window"]["end"]).replace("Z", "+00:00"))
    return lambda: end - timedelta(seconds=seconds)


@needs_opa
def test_an_osint_fetch_is_capped_at_the_window_end(signed, box, monkeypatch):
    # A fetch started 90 seconds before the window ended got its profile's 300 seconds.
    timeouts = []
    monkeypatch.setattr(osint.container, "_container", lambda cmd, name, timeout, **k: timeouts.append(timeout) or box.container(cmd, name, timeout, **k))
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    doc = verified(signed)
    assert go(box, call(), doc, now=seconds_before_the_window_end(doc, 90)).status == "done"
    assert 0 < timeouts[-1] <= 90 < profile.load("osint", "crtsh").timeout_seconds


def _slow_guard(monkeypatch, doc, left, guard_seconds):
    """The lookup's clock, `left` seconds before the window ends, moved `guard_seconds` on by each guard start."""
    from datetime import datetime, timedelta

    end = datetime.fromisoformat(str(doc["window"]["end"]).replace("Z", "+00:00"))
    clock = [end - timedelta(seconds=left)]
    start = osint.guard.start

    def slow(*a, **k):
        clock[0] += timedelta(seconds=guard_seconds)
        return start(*a, **k)

    monkeypatch.setattr(osint.guard, "start", slow)
    return lambda: clock[0]


@needs_opa
def test_an_osint_fetch_is_capped_at_the_window_end_measured_after_its_guard_starts(signed, box, monkeypatch):
    # The cap was measured before the guard started.
    timeouts = []
    monkeypatch.setattr(osint.container, "_container", lambda cmd, name, timeout, **k: timeouts.append(timeout) or box.container(cmd, name, timeout, **k))
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    doc = verified(signed)
    assert go(box, call(), doc, now=_slow_guard(monkeypatch, doc, 90, 40)).status == "done"
    assert 0 < timeouts[-1] <= 50


@needs_opa
def test_an_osint_fetch_whose_guard_comes_up_after_the_window_end_never_starts(signed, box, monkeypatch):
    timeouts = []
    monkeypatch.setattr(osint.container, "_container", lambda cmd, name, timeout, **k: timeouts.append(timeout) or box.container(cmd, name, timeout, **k))
    doc = verified(signed)
    result = go(box, call(), doc, now=_slow_guard(monkeypatch, doc, 30, 40))
    assert timeouts == []
    q = entries(osint.QUERY)[-1]
    assert result.status == "halted" and result.failure_class == "policy", (result.status, result.reasons)
    assert q["status"] == "halted" and q["cause"] == "window_closed" and q["failure_class"] == "policy" and q["sent"] is False


@needs_opa
@pytest.mark.parametrize("confirmed", [True, False])
def test_an_osint_fetch_killed_at_the_window_end_is_halted_window_closed(signed, box, monkeypatch, confirmed):
    # The kill at the capped timeout read as the fetcher's own timeout, failed with class tool, though the window ending stopped it.
    def killed(cmd, name, timeout, **_):
        box.cmds.append(cmd)
        cut = subprocess.TimeoutExpired(cmd, timeout)
        if confirmed:
            raise osint.run.RunError(f"tool did not finish in {timeout} seconds and was killed") from cut
        raise osint.container.UnstoppedError(f"tool did not finish in {timeout} seconds and Knight could not confirm its kill: stalled; its container {name} may still run") from cut

    monkeypatch.setattr(osint.container, "_container", killed)
    doc = verified(signed)
    result = go(box, call(), doc, now=seconds_before_the_window_end(doc, 90))
    q = entries(osint.QUERY)[-1]
    assert result.status == "halted" and result.failure_class == "policy", (result.status, result.reasons)
    assert q["status"] == "halted" and q["cause"] == "window_closed" and q["failure_class"] == "policy" and q["sent"] is True
    assert q.get("unstopped", False) is (not confirmed)


@pytest.fixture
def signed_fractional_end(signed):
    """`signed`'s scope, signed again with a window end half a second past a whole second, as the scope schema allows."""
    path, public = signed
    doc = yaml.safe_load(path.read_text())
    doc["scope"]["window"]["end"] = "2027-12-31T23:59:59.5Z"
    doc.pop("signature", None)
    path.write_text(yaml.safe_dump(doc))
    scope.sign(path, path.parent / "op.key")
    return path, public


@needs_opa
def test_an_osint_fetch_killed_at_a_fractional_window_end_is_halted_window_closed(signed_fractional_end, box, monkeypatch):
    # Failed before its fix: the hard deadline is cut to the second, so it read as earlier than the
    # window end 23:59:59.5, and a fetch killed there failed as the fetcher's own timeout.
    def killed(cmd, name, timeout, **_):
        box.cmds.append(cmd)
        raise osint.run.RunError(f"tool did not finish in {timeout} seconds and was killed") from subprocess.TimeoutExpired(cmd, timeout)

    monkeypatch.setattr(osint.container, "_container", killed)
    doc = verified(signed_fractional_end)
    result = go(box, call(), doc, now=seconds_before_the_window_end(doc, 90))
    q = entries(osint.QUERY)[-1]
    assert result.status == "halted" and result.failure_class == "policy", (result.status, result.reasons)
    assert q["status"] == "halted" and q["cause"] == "window_closed" and q["failure_class"] == "policy"


@needs_opa
def test_an_osint_fetch_whose_guard_comes_up_after_a_fractional_window_end_is_halted_window_closed(signed_fractional_end, box, monkeypatch):
    # Failed before its fix: refused as infra_transient, the hard deadline passing before the fetch.
    doc = verified(signed_fractional_end)
    result = go(box, call(), doc, now=_slow_guard(monkeypatch, doc, 30, 40))
    q = entries(osint.QUERY)[-1]
    assert result.status == "halted" and result.failure_class == "policy", (result.status, result.reasons)
    assert q["status"] == "halted" and q["cause"] == "window_closed" and q["sent"] is False


@needs_opa
def test_an_osint_fetch_whose_own_timeout_fires_before_the_window_end_is_still_the_fetchers_failure(signed, box, monkeypatch):
    def killed(cmd, name, timeout, **_):
        raise osint.run.RunError(f"tool did not finish in {timeout} seconds and was killed") from subprocess.TimeoutExpired(cmd, timeout)

    monkeypatch.setattr(osint.container, "_container", killed)
    doc = verified(signed)
    result = go(box, call(), doc, now=seconds_before_the_window_end(doc, 7200))
    q = entries(osint.QUERY)[-1]
    assert result.status == "failed" and q["failure_class"] == "tool" and "cause" not in q


@needs_opa
def test_a_reply_cut_off_at_its_deadline_keeps_its_status_and_what_arrived(signed, box):
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"), error="the reply took longer than 60 seconds and was cut off")]
    result = go(box, call(), verified(signed))
    q = entries(osint.QUERY)[-1]
    assert q["sent"] is True and q["http_status"] == 200 and q["status"] == "failed"
    assert result.facts == 3 and "took longer" in result.reasons[0]


@needs_opa
def test_a_429_cut_off_still_stops_the_source(signed, box):
    box.outputs = [envelope("certificates for %.example.com", b"", status=429, error="the reply took longer than 60 seconds and was cut off")]
    assert go(box, call(), verified(signed)).stopped == 429
    assert go(box, call(), verified(signed)).status == "refused"


@needs_opa
def test_concurrent_lookups_wait_their_turn(signed, box, monkeypatch, frozen):
    import threading
    import time

    def slow(cmd, name, timeout, **_):
        box.cmds.append(cmd)
        time.sleep(0.3)
        return subprocess.CompletedProcess(cmd, 0, envelope("certificates for %.example.com", b"[]"), b"")

    monkeypatch.setattr(osint.container, "_container", slow)
    s = verified(signed)
    threads = [threading.Thread(target=go, args=(box, call(run_id=f"c{i}"), s), kwargs={"now": frozen}) for i in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(box.cmds) == 3 and box.sleeps == [12.0, 12.0]


def test_a_dotted_person_name_in_a_certificate_is_counted_not_kept():
    body = json.dumps([{"common_name": "Jane.Doe", "name_value": "Jane.Doe\nwww.example.com", "issuer_name": "O=Example CA"}]).encode()
    out = osint_parse.crtsh_json_v1(body, "example.com", osint_parse.Redactor(KEY, "redact"))
    assert [f["value"] for f in out["facts"]] == ["www.example.com"] and out["counts"]["outside_listed_subjects"] == 1
    assert "jane" not in dumped(out).lower()


def test_names_under_any_listed_subject_are_kept():
    body = json.dumps([{"name_value": "www.example.com\nmail.example.net\nother.example.org"}]).encode()
    out = osint_parse.crtsh_json_v1(body, "example.com", osint_parse.Redactor(KEY, "redact"), ["example.com", "mail.example.net"])
    assert [f["value"] for f in out["facts"]] == ["mail.example.net", "www.example.com"]


def test_tokens_and_categories_are_capped_and_the_overflow_counted(monkeypatch):
    monkeypatch.setattr(osint_parse, "MAX_TOKENS", 5)
    monkeypatch.setattr(osint_parse, "MAX_CATEGORIES", 3)
    red = osint_parse.Redactor(KEY, "redact")
    for i in range(20):
        red.person(f"user{i}@host{i}.example.com", f"certificate email at host{i}.example.com" + "x" * 300)
    s = red.summary()
    assert len(s["tokens"]) == 5 and s["over_cap"]["tokens"] == 15
    assert len(s["people_by_category"]) == 4 and s["people_by_category"][osint_parse.OTHER] == 17 and s["over_cap"]["categories"] == 17
    assert sum(s["people_by_category"].values()) == 20
    assert all(len(c) <= osint_parse.MAX_CATEGORY for c in s["people_by_category"])


def test_the_docs_say_what_the_code_does():
    design = (ROOT / "docs" / "osint.md").read_text()
    lane = (ROOT / "docs" / "tools" / "osint.md").read_text()
    assert "void lookups" not in design.replace("does not count void lookups", "")
    assert "casefolded and whitespace collapsed" in design and "casefolded and whitespace collapsed" in lane
    # The registries are told by what they run. The page names Google where a program asks its storage or its resolver.
    [registries] = [line for line in lane.splitlines() if line.startswith("| `rdap` |")]
    assert "the registries for com and net, org, two registries that run many" in registries and "Google" not in registries
    assert "Google and Identity Digital registries" not in lane and "the com and net, org, Google" not in design


# --- more of the same
# ---------------------------------------------------------------------- Each test below
# failed before its fix.


def _slow_connect(monkeypatch, *, raw_early):
    """A connection whose connect or handshake outlasts the deadline. With raw_early the TCP socket exists and the
    handshake hangs until it is shut down; without, the connection itself is slow and returns after the deadline."""
    import threading
    import time

    f = fetcher()
    shut = threading.Event()
    sent = []

    class Raw:
        def shutdown(self, how):
            shut.set()

    class Conn:
        def __init__(self, host, address, context, deadline=None):
            self.sock = None
            self.raw = None

        def connect(self):
            if raw_early:
                self.raw = Raw()
                if not shut.wait(5):
                    raise AssertionError("the handshake was never cut off")
                raise OSError("handshake cut off")
            time.sleep(0.8)
            self.raw = Raw()
            self.sock = self.raw

        def request(self, *a, **k):
            if self.sock is None:
                self.connect()
            sent.append(a)

        def getresponse(self):
            raise OSError("no reply in this test")

        def close(self):
            pass

    monkeypatch.setattr(f, "Pinned", Conn)
    monkeypatch.setattr(f, "DEADLINE_SECONDS", 0.5)
    return f, sent


@pytest.mark.parametrize("raw_early", [True, False])
def test_the_watchdog_ends_a_slow_connect_or_handshake_and_nothing_is_sent(monkeypatch, raw_early):
    import time

    f, sent = _slow_connect(monkeypatch, raw_early=raw_early)
    started = time.monotonic()
    out = f.ask("crt.sh", PUBLIC, f.questions("crtsh", "/", "domain", "example.com", [])[0], None)
    assert time.monotonic() - started < 2 and sent == []
    assert out["status"] is None and "0.5 second deadline" in out["error"]


def test_a_cut_off_names_the_run_budget_when_that_ended_it(monkeypatch):
    import time

    f = _dripping(monkeypatch)
    monkeypatch.setattr(f, "DEADLINE_SECONDS", 30)
    out = f.ask("crt.sh", PUBLIC, f.questions("crtsh", "/", "domain", "example.com", [])[0], None, until=time.monotonic() + 0.4)
    assert "budget ran out" in out["error"] and "30 second" not in out["error"]


@needs_opa
def test_one_cut_off_dns_reply_costs_only_its_question(signed, box):
    answers = dns_answers()
    questions = ["MX example.com", "TXT example.com", "TXT _dmarc.example.com", "TXT _mta-sts.example.com", "TXT s1._domainkey.example.com", "TXT old._domainkey.example.com"]
    box.outputs = [b"".join(envelope(q, answers[q]) for q in questions[:-1]) + envelope(questions[-1], answers[questions[-1]][:7], error="cut off")]
    result = go(box, call(tool="mail_posture"), verified(signed))
    assert result.record is not None
    posture = osint.summary("lab-001")["facts"][0]
    assert posture["dkim"] == {"s1": "present"} and posture["unparseable"] == ["TXT old._domainkey.example.com"]
    assert posture["dmarc"]["p"] == "reject" and posture["mx"]


@needs_opa
def test_the_rate_wait_holds_across_engagements(signed, box, frozen):
    box.outputs = [envelope("certificates for %.example.com", b"[]"), envelope("certificates for %.example.com", b"[]")]
    first = verified(signed)
    other = verified(signed)
    other["engagement"] = "lab-002"
    assert go(box, call(), first, now=frozen).status == "done"
    assert box.sleeps == []
    assert go(box, {**call(), "engagement": "lab-002"}, other, now=lambda: LATER).status == "done"
    assert box.sleeps == [7.0]


@needs_opa
def test_the_chain_wait_holds_when_the_lock_stamp_is_older(signed, box, frozen):
    # The longer of two waits applies: the chain's last query and the lock's last send. With the lock stamped long ago,
    # only the chain can give the second lookup its 7 seconds, so a lookup that ignored the chain would not wait.
    box.outputs = [envelope("certificates for %.example.com", b"[]"), envelope("certificates for %.example.com", b"[]")]
    go(box, call(), verified(signed), now=frozen)
    lock = run.knight_home() / "osint-locks" / "crtsh.lock"
    lock.write_text(f"{(AT - timedelta(seconds=100)).timestamp():.6f}")
    go(box, call(run_id="r2"), verified(signed), now=lambda: LATER)
    assert box.sleeps == [7.0]


@needs_opa
def test_the_lock_stamps_the_send_after_the_wait_not_the_moment_the_wait_was_decided(signed, box, monkeypatch):
    # Here the clock moves as the lookup sleeps. The second lookup waits 12 seconds and sends at AT + 12, so another
    # engagement asking 5 seconds after that send owes 7. A stamp taken when the wait was decided would read AT, and
    # that engagement would send at once, 5 seconds after the last request to crt.sh.
    clock = [AT]
    monkeypatch.setattr(audit, "_now", lambda: clock[0].strftime("%Y-%m-%dT%H:%M:%S.%fZ"))

    def sleep(seconds):
        box.sleeps.append(seconds)
        clock[0] += timedelta(seconds=seconds)

    def ask(c, scope_doc):
        return osint.execute(c, scope_doc, resolver=lambda host: PUBLIC, sleep=sleep, now=lambda: clock[0])

    box.outputs = [envelope("certificates for %.example.com", b"[]") for _ in range(3)]
    first, other = verified(signed), verified(signed)
    other["engagement"] = "lab-002"
    assert ask(call(), first).status == "done"
    assert ask(call(run_id="r2"), first).status == "done"
    clock[0] += timedelta(seconds=5)
    assert ask({**call(), "engagement": "lab-002"}, other).status == "done"
    assert box.sleeps == [12.0, 7.0]


@needs_opa
@pytest.mark.parametrize("ends", ["well", "cut off"])
def test_another_engagement_waits_from_the_end_of_a_lookup_and_not_from_its_start(signed, box, monkeypatch, ends):
    """A lookup may ask many questions, the last of them long after its container started. Failed before its fix: the stamp was the start
    alone, so after a lookup of 40 seconds another engagement asked crt.sh 5 seconds later, where its pace is one question in 12."""
    clock = [AT]
    monkeypatch.setattr(audit, "_now", lambda: clock[0].strftime("%Y-%m-%dT%H:%M:%S.%fZ"))

    def forty_seconds(cmd, name, timeout, **more):
        clock[0] += timedelta(seconds=40)
        if ends == "cut off" and not box.sleeps and len(box.outputs) == 2:
            box.outputs.pop(0)
            raise osint.run.RunError(f"tool did not finish in {timeout} seconds and was killed") from subprocess.TimeoutExpired(cmd, timeout)
        return box.container(cmd, name, timeout, **more)

    monkeypatch.setattr(osint.container, "_container", forty_seconds)
    box.outputs = [envelope("certificates for %.example.com", b"[]") for _ in range(2)]
    first, other = verified(signed), verified(signed)
    other["engagement"] = "lab-002"

    def ask(c, scope_doc):
        return osint.execute(c, scope_doc, resolver=lambda host: PUBLIC, sleep=box.sleeps.append, now=lambda: clock[0])

    assert ask(call(), first).status == ("done" if ends == "well" else "failed") and box.sleeps == []
    clock[0] += timedelta(seconds=5)
    assert ask({**call(), "engagement": "lab-002"}, other).status == "done"
    assert box.sleeps == [7.0]


def test_the_lock_file_records_the_last_send_and_a_garbled_one_waits_in_full(tmp_path, monkeypatch):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path))
    with osint.source_lock("crtsh") as held:
        assert held.last_sent(100.0) is None
        held.sent(42.5)
        assert held.last_sent(100.0) == 42.5
    # Failed before its fix: the file was emptied first, so a write that found no room left the source as never asked.
    with osint.source_lock("crtsh") as held, monkeypatch.context() as patch:
        patch.setattr(osint.os, "write", lambda fd, data: (_ for _ in ()).throw(OSError(28, "No space left on device")))
        with pytest.raises(OSError, match="No space"):
            held.sent(99.5)
        assert held.last_sent(100.0) == 42.5
    with osint.source_lock("crtsh") as held:
        held.sent(7.5)
        assert held.last_sent(100.0) == 7.5
    (tmp_path / "osint-locks" / "crtsh.lock").write_text("not a time")
    with osint.source_lock("crtsh") as held:
        assert held.last_sent(100.0) == 100.0
    assert oct((tmp_path / "osint-locks" / "crtsh.lock").stat().st_mode & 0o777) == "0o600"


def in_thread(fn, wait: float = 5.0) -> tuple[bool, object, float]:
    """Run fn on a daemon thread for at most `wait` seconds: whether it ended, what it returned or raised, and how long it took."""
    out: dict[str, object] = {}

    def body():
        try:
            out["value"] = fn()
        except BaseException as exc:  # noqa: BLE001 - handed back to the test
            out["value"] = exc

    started = time.monotonic()
    worker = threading.Thread(target=body, daemon=True)
    worker.start()
    worker.join(wait)
    return not worker.is_alive(), out.get("value"), time.monotonic() - started


def test_a_name_lookup_that_hangs_is_cut_off(monkeypatch):
    # Slice 1.6: osint.resolve_host called getaddrinfo with no limit, so a system resolver that never answered held
    # the lookup, and its worker, for good. Each query now gets 5 seconds and the lookup 10 in all.
    real = (getattr(osint, "LOOKUP_QUERY_SECONDS", None), getattr(osint, "LOOKUP_SECONDS", None))
    release, asked = threading.Event(), []

    def hangs(host, port, *args, **kwargs):
        asked.append(host)
        release.wait(30)
        raise socket.gaierror("released by the test")

    monkeypatch.setattr(socket, "getaddrinfo", hangs)
    monkeypatch.setattr(osint, "LOOKUP_QUERY_SECONDS", 0.2, raising=False)
    try:
        ended, value, took = in_thread(lambda: osint.resolve_host("crt.sh"))
    finally:
        release.set()
    assert ended, "the lookup was still waiting on the resolver after 5 seconds"
    assert isinstance(value, osint.OsintError) and "did not answer within 0.2 seconds" in str(value)
    # A resolver that hangs on one query is not asked a second one.
    assert took < 2 and asked == ["crt.sh"]
    assert real == (5, 10)


def test_a_name_lookup_with_no_ipv4_address_asks_for_ipv6_within_the_total(monkeypatch):
    families = []

    def answers(host, port, family=0, *args, **kwargs):
        families.append(family)
        if family == socket.AF_INET:
            time.sleep(0.2)
            raise socket.gaierror("no IPv4 address")
        return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", (PUBLIC, port, 0, 0))]

    monkeypatch.setattr(socket, "getaddrinfo", answers)
    assert osint.resolve_host("crt.sh") == PUBLIC
    assert families == [socket.AF_INET, socket.AF_INET6]
    # The second query gets only what is left of the total: here 0.05 of a 0.25 second lookup.
    monkeypatch.setattr(osint, "LOOKUP_SECONDS", 0.25)
    families.clear()
    release = threading.Event()

    def v6_hangs(host, port, family=0, *args, **kwargs):
        if family == socket.AF_INET6:
            release.wait(30)
        return answers(host, port, family)

    monkeypatch.setattr(socket, "getaddrinfo", v6_hangs)
    try:
        ended, value, took = in_thread(lambda: osint.resolve_host("crt.sh"))
    finally:
        release.set()
    assert ended and isinstance(value, osint.OsintError) and took < 1


def test_the_source_lock_wait_is_bounded(tmp_path, monkeypatch):
    # The source lock was a blocking flock, so a holder that hung held every later lookup of that source,
    # in every process, for good. A waiter now gives up after the source's rate wait plus 30 seconds.
    real = getattr(osint, "SOURCE_LOCK_SLACK_SECONDS", None)
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path))
    monkeypatch.setattr(osint, "SOURCE_LOCK_SLACK_SECONDS", 0.2, raising=False)
    monkeypatch.setattr(osint, "interval_seconds", lambda src: 0.1)
    folder = tmp_path / "osint-locks"
    folder.mkdir(mode=0o700)
    holder = os.open(folder / "crtsh.lock", os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(holder, fcntl.LOCK_EX)

    def take():
        with osint.source_lock("crtsh"):
            return "held"

    try:
        ended, value, took = in_thread(take)
    finally:
        fcntl.flock(holder, fcntl.LOCK_UN)
        os.close(holder)
    assert ended, "the lookup was still waiting for the source lock after 5 seconds"
    assert isinstance(value, getattr(audit, "LockTimeout", ())) and value.failure_class == "infra_transient"
    assert "lock" in str(value) and 0.3 <= took < 2
    with osint.source_lock("crtsh") as held:
        assert held.last_sent(100.0) is None
    assert real == 30


@needs_opa
def test_a_source_lock_that_stays_held_fails_the_lookup_as_infrastructure(signed, box, monkeypatch):
    monkeypatch.setattr(osint, "SOURCE_LOCK_SLACK_SECONDS", 0.2)
    monkeypatch.setattr(osint, "interval_seconds", lambda src: 0.1)
    folder = paths.private_dir(run.knight_home() / "osint-locks")
    holder = os.open(folder / "crtsh.lock", os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(holder, fcntl.LOCK_EX)
    try:
        result = go(box, call(), verified(signed))
    finally:
        fcntl.flock(holder, fcntl.LOCK_UN)
        os.close(holder)
    assert result.status == "failed" and result.failure_class == "infra_transient"
    assert "the lock of source crtsh was still locked" in result.reasons[0]
    assert box.cmds == [] and box.sleeps == []
    (q,) = entries(osint.QUERY)
    assert q["status"] == "failed" and q["failure_class"] == "infra_transient" and q["sent"] is False
    assert audit.CALL_STARTED not in [e["kind"] for e in audit.read("lab-001")]


def test_a_chain_lock_timeout_fails_the_lookup_as_infrastructure(signed, box, monkeypatch):
    # Slice 1.6: a LockTimeout reading the chain for the source's stop escaped osint.execute, and the dispatcher
    # recorded it as infra_fatal. The lookup now fails as infra_transient, recorded, with nothing sent.
    def locked(engagement):
        raise audit.LockTimeout(f"the audit chain of {engagement!r} was still locked by another writer after 60 seconds")

    monkeypatch.setattr(osint, "chain", locked)
    result = go(box, call(), verified(signed))
    assert result.status == "failed" and result.failure_class == "infra_transient" and "still locked" in result.reasons[0]
    (q,) = entries(osint.QUERY)
    assert q["failure_class"] == "infra_transient" and q["sent"] is False and box.cmds == []


def test_the_docs_describe_the_token_cap_as_the_code_counts_it():
    lane = (ROOT / "docs" / "tools" / "osint.md").read_text()
    assert "past either cap a field is still counted, under `other person field`" not in lane
    assert "over_cap.tokens" in lane and "over_cap.categories" in lane


# --- one container pipeline: what a call leaves behind ----------------------------------


@needs_opa
def test_what_an_osint_call_leaves_behind_is_unchanged(signed, box, idle_daemons, monkeypatch):
    # The fetcher's command, guard starts and stops, the facts record, the waits and the audit chain of a lookup
    # that finishes, one whose fetch is cut off, and one halted while its guard starts, held against a file written
    # before run.py and osint.py moved onto one container pipeline (tests/parity.py).
    import parity

    parity.freeze(monkeypatch, osint, audit, run)
    guards = parity.GuardLog(on_start=lambda got: got["run_id"] == "o3" and audit.halt("lab-001", "drill", "tester"))
    monkeypatch.setattr(osint.guard, "start", guards.start)
    monkeypatch.setattr(osint.guard, "stop", guards.stop)
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    results = [go(box, call(run_id="o1"), verified(signed))]

    def killed(cmd, name, timeout, **_):
        box.cmds.append(cmd)
        # As container._container raises it, from the timeout, so the query reads as the fetcher's own failure.
        raise osint.run.RunError("tool did not finish in 300 seconds and was killed") from subprocess.TimeoutExpired(cmd, 300)

    monkeypatch.setattr(osint.container, "_container", killed)
    results += [go(box, call(run_id=r), verified(signed)) for r in ("o2", "o3")]
    assert [r.status for r in results] == ["done", "failed", "halted"]
    parity.check("osint", {
        "results": [{"status": r.status, "reasons": r.reasons, "queries": r.queries, "facts": r.facts, "candidates": r.candidates, "people": r.people, "stopped": r.stopped, "record": r.record.name if r.record else None} for r in results],
        "record": sealed.text(results[0].record),
        "docker": box.cmds,
        "guards": guards.events,
        "sleeps": box.sleeps,
        "chain": audit.chain_path("lab-001").read_text(),
    })


@needs_opa
def test_the_fetchers_guard_starts_from_the_image_made_ready_before_the_wait(signed, box, monkeypatch):
    # The guard itself makes the egress network exist, and it starts as a fetcher's guard, with resolve mode off.
    started = []
    monkeypatch.setattr(osint.guard, "start", lambda *a, **k: started.append(k) or a[2])
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    assert go(box, call(), verified(signed)).status == "done"
    # A fetcher's call has an id, so its guard carries the call's labels and an --until.
    (kw,) = started
    assert re.fullmatch(r"[0-9a-f]{32}", kw["call_id"]) and kw["attempt"] == 1 and kw["deadline"] < kw["until"]
    # Every guard start takes three more keywords; a fetcher's guard opens no callback leg and is no OAST call's.
    assert {k: v for k, v in kw.items() if k not in ("call_id", "deadline", "until")} == {"port": 443, "image": "knight-guard:test", "daemon": daemons.lanes(), "resolve": False, "attempt": 1, "step": None,
                                                                                        "callback": None, "callback_port": None, "oast": False}


# --- The osint guard opens only TCP 443 -----------------------------------------
# Each test below failed before its fix.


@needs_opa
@pytest.mark.parametrize("tool", ["crtsh", "rdap", "mail_posture"])
def test_every_osint_guard_opens_only_tcp_443(signed, box, tool):
    # The fetcher connects to TCP 443 only. A guard with no port opens every port and protocol on the address,
    # so a resolver's plain DNS on 53 or crt.sh's Postgres port sat one wrong fetch away from the container.
    box.outputs = [b""]
    go(box, call(tool=tool), verified(signed))
    assert box.guards[0] == (PUBLIC, "knight-egress", "osint")
    assert box.guard_ports == [443]


@needs_opa
def test_each_rdap_redirect_hop_starts_its_own_guard_on_443(signed, box):
    # A redirect is a second call with its own guard. An http Location is asked at the bundled https base for
    # its host, so the second guard opens 443 too and the fetcher never needs port 80.
    box.outputs = [
        envelope("ip 198.51.100.0/24", b"", status=302, location="http://rdap.db.ripe.net/ip/198.51.100.0/24"),
        envelope("ip 198.51.100.0/24", fixture("rdap_ip_example.json")),
    ]
    result = go(box, call(tool="rdap", kind="ip_range", subject="198.51.100.0/24"), verified(signed))
    assert result.status == "done", result.reasons
    assert [g[0] for g in box.guards] == [PUBLIC, "stopped", PUBLIC, "stopped"]
    assert box.guard_ports == [443, 443]
    assert box.cmds[1][box.cmds[1].index("--url") + 1] == "https://rdap.db.ripe.net/"


@pytest.mark.parametrize("first", [
    "https://cloudflare-dns.com:8443/dns-query",
    "http://cloudflare-dns.com/dns-query",
    "https://cloudflare-dns.com:99999/dns-query",
])
def test_a_resolver_on_another_port_is_refused_before_anything_runs(signed, box, monkeypatch, first):
    # A resolver in config/knight.toml passes the gate on its host alone. On another port or scheme the guard
    # could not reach it and the fetcher would refuse it after a guard and a container had started, and the
    # source lock would stamp a send that never happened. It is refused, and recorded, before the gate is asked.
    monkeypatch.setattr(osint.authorize, "resolvers", lambda path=None: [first, "https://dns.google/dns-query"])

    def asked(call, scope):
        raise AssertionError("the gate was asked about a destination the guard cannot open")

    monkeypatch.setattr(osint.gate, "ask", asked)
    box.outputs = [b""]
    result = go(box, call(tool="mail_posture"), verified(signed))
    assert result.status == "refused" and "the one port the osint guard opens" in result.reasons[0]
    assert box.cmds == [] and box.guards == [] and "resolved" not in box.__dict__
    q = entries(osint.QUERY)
    assert len(q) == 1 and q[0]["sent"] is False and q[0]["status"] == "refused"


@pytest.mark.parametrize("url,ok", [
    ("https://crt.sh/", True),
    ("https://crt.sh:443/", True),
    ("http://crt.sh/", False),
    ("https://crt.sh:80/", False),
    ("https://crt.sh:5432/", False),
    ("https://crt.sh:notaport/", False),
])
def test_destination_takes_only_an_https_address_on_the_guards_port(url, ok):
    # Every source and every redirect hop picks its URL here, so this is the one place a port is checked.
    src = osint.source("crtsh")
    if ok:
        assert osint.destination("crtsh", src, "domain", "example.com", {}, via=url) == ("crt.sh", url)
    else:
        with pytest.raises(osint.OsintError, match="the one port the osint guard opens"):
            osint.destination("crtsh", src, "domain", "example.com", {}, via=url)


# --- A never-auto effect on an osint source --------------------------------------
# Each test below failed before its fix.


def crtsh_with_effect(tmp_path, monkeypatch):
    """A copy of the gate and catalog where crt.sh carries a never-auto effect, as a source that verifies a found secret would."""
    root = tmp_path / "gate-root"
    for part in ("policy", "catalog", "config"):
        shutil.copytree(ROOT / part, root / part)
    cat = root / "catalog" / "tools.yaml"
    data = yaml.safe_load(cat.read_text())
    data["catalog"]["tools"]["crtsh"]["never_auto"] = ["credential_use"]
    cat.write_text(yaml.safe_dump(data))
    # The gate loads its rule files only from a root where git tracks them.
    (root / "scripts").mkdir()
    shutil.copy(ROOT / "scripts" / "tracked.py", root / "scripts" / "tracked.py")
    gitrepo.init(root)
    gitrepo.stage(root, *gate.RULE_FILES, "scripts/tracked.py")
    # The tool set a lookup records (GA-305a) reads each third-party tool's lock from the gate's root.
    for folder in supply.locked_folders(ROOT):
        layout.folder(folder, root).mkdir(parents=True)
        shutil.copy(layout.folder(folder, ROOT) / supply.LOCK, layout.folder(folder, root) / supply.LOCK)
    # Only gate.ask and the tool set read the patched root; every other module imported repo_root by name and keeps the
    # real catalog.
    monkeypatch.setattr(osint.gate, "repo_root", lambda: root)


@needs_opa
def test_a_lookup_with_a_never_auto_effect_is_refused_at_the_gate(signed, box, tmp_path, monkeypatch):
    # The osint allow skipped never-auto effects, so the lookup ran while the gate's own reasons said it needed a
    # signature, and no approval can sign a lookup yet. It is refused and recorded before the source's name is resolved.
    crtsh_with_effect(tmp_path, monkeypatch)
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    result = go(box, call(), verified(signed))
    assert result.status == "refused"
    assert result.reasons == ['"crtsh" has never-auto effects ["credential_use"]: no approval can sign an osint lookup yet; add each effect to autonomy.allow_never_auto and re-sign the scope']
    assert box.cmds == [] and box.guards == [] and "resolved" not in box.__dict__
    q = entries(osint.QUERY)
    assert len(q) == 1 and q[0]["status"] == "refused" and q[0]["sent"] is False


@needs_opa
def test_a_scope_that_lifts_the_effect_by_name_lets_the_lookup_run(signed, box, tmp_path, monkeypatch):
    # Guards against refusing too much: the signed scope lifts a never-auto effect by name for a lookup as for any call.
    crtsh_with_effect(tmp_path, monkeypatch)
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    doc = verified(signed)
    doc["autonomy"] = {"level": "ask", "allow_never_auto": ["credential_use"]}
    result = go(box, call(), doc)
    assert result.status == "done", result.reasons
    assert len(box.cmds) == 1


# --- Run and lane stops, and a halt while the fetch runs -------------------------
# Each test below failed before its fix.

LANE_STOP = "lane osint stopped: call 0 reached a flagged decoy (example.org)"
RUN_STOP = "run paused as likely injection: the gate refused 3"
MARKS = {"run_stopped", "lane_stopped", "source_stopped"}


def crtsh_reply(body: bytes = b"[]") -> bytes:
    return envelope("certificates for %.example.com", body)


@needs_opa
def test_a_stopped_osint_lane_refuses_the_lookup_before_its_rate_wait(signed, box):
    # The dispatcher stops a lane once a call in it reaches a flagged decoy. osint.execute took no lane stop, so a
    # lookup checked after that still resolved its source, waited out the rate and sent its questions.
    box.outputs = [crtsh_reply()]
    assert go(box, call(run_id="r0"), verified(signed)).status == "done"
    result = go(box, call(run_id="r0"), verified(signed), lane_stopped=lambda: LANE_STOP)
    assert result.status == "refused" and result.reasons == [LANE_STOP]
    # Nothing resolved, no wait, no guard and no fetch beyond the first lookup's.
    assert box.resolved == ["crt.sh"] and box.sleeps == [] and len(box.cmds) == 1 and len(box.guards) == 2
    q = entries(osint.QUERY)[-1]
    assert q["lane_stopped"] is True and "run_stopped" not in q and q["sent"] is False and q["status"] == "refused"


@needs_opa
def test_a_stopped_run_refuses_the_lookup_before_its_rate_wait(signed, box):
    # A run paused as likely injection, or whose run credential was revoked, starts nothing more (decision 0016
    # point 6). osint.execute took no run stop, so a lookup in such a run still went out.
    box.outputs = [crtsh_reply()]
    assert go(box, call(run_id="r0"), verified(signed)).status == "done"
    result = go(box, call(run_id="r0"), verified(signed), run_stopped=lambda: RUN_STOP)
    assert result.status == "refused" and result.reasons == [RUN_STOP]
    assert box.resolved == ["crt.sh"] and box.sleeps == [] and len(box.cmds) == 1 and len(box.guards) == 2
    q = entries(osint.QUERY)[-1]
    assert q["run_stopped"] is True and "lane_stopped" not in q and q["sent"] is False and q["status"] == "refused"


@needs_opa
@pytest.mark.parametrize("hook,why", [("run_stopped", RUN_STOP), ("lane_stopped", LANE_STOP)])
def test_a_stop_that_comes_during_the_rate_wait_sends_nothing(signed, box, monkeypatch, hook, why):
    # crt.sh's wait is 12 seconds. A run or lane stopped in that time is asked again once the wait ends, before the
    # container backend is reached, so no guard starts and the source lock stamps no second send.
    box.outputs = [crtsh_reply()]
    assert go(box, call(run_id="r0"), verified(signed)).status == "done"
    lock = run.knight_home() / "osint-locks" / "crtsh.lock"
    stamped = lock.read_text()

    def reached(*args, **kwargs):
        raise AssertionError("the container backend was reached after the stop")

    monkeypatch.setattr(osint.container.Docker, "run", reached)
    result = go(box, call(run_id="r0"), verified(signed), **{hook: lambda: why if box.sleeps else None})
    assert result.status == "refused" and result.reasons == [why]
    assert len(box.sleeps) == 1 and len(box.cmds) == 1 and len(box.guards) == 2 and lock.read_text() == stamped
    q = entries(osint.QUERY)[-1]
    assert q[hook] is True and q["sent"] is False


@needs_opa
@pytest.mark.parametrize("moved, cls, marked", [(("signed again", False), failure.OPERATOR, None), (("the run is over", True), failure.POLICY, True)])
def test_a_scope_signed_again_during_the_rate_wait_sends_nothing(signed, box, monkeypatch, moved, cls, marked):
    """Failed before: a lookup read the scope as its worker took it, waited out the source's rate and was sent under the old one."""
    box.outputs = [crtsh_reply()]
    assert go(box, call(run_id="r0"), verified(signed)).status == "done"
    lock = run.knight_home() / "osint-locks" / "crtsh.lock"
    stamped = lock.read_text()
    result = go(box, call(run_id="r0"), verified(signed), scope_moved=lambda: moved if box.sleeps else None)
    assert result.status == "refused" and result.reasons == [moved[0]] and result.failure_class == cls
    assert len(box.sleeps) == 1 and len(box.cmds) == 1 and lock.read_text() == stamped
    q = entries(osint.QUERY)[-1]
    assert q["sent"] is False and q.get("run_stopped") is marked


@needs_opa
def test_an_osint_lane_stopped_once_the_guard_is_up_stops_the_fetch(signed, box):
    # Starting a guard can take a while. A lane stopped in that time stops a tool before it starts; the fetch went on.
    box.outputs = [crtsh_reply()]
    result = go(box, call(), verified(signed), lane_stopped=lambda: LANE_STOP if box.guards else None)
    assert result.status == "refused" and result.reasons == [LANE_STOP]
    assert box.cmds == [] and [g[0] for g in box.guards] == [PUBLIC, "stopped"]
    q = entries(osint.QUERY)
    assert len(q) == 1 and q[0]["lane_stopped"] is True and q[0]["sent"] is False
    # Nothing went out, so the source lock records no send and the next call owes no wait.
    assert (run.knight_home() / "osint-locks" / "crtsh.lock").read_text() == ""


@needs_opa
def test_a_run_stopped_once_the_guard_is_up_reads_as_refused_not_halted(signed, box):
    # Only the kill switch reads as halted; a call that follows a run stop is refused, as run.execute refuses it.
    # Before, every stop seen at the guard read as halted, which the CLI reports with the halt's exit code.
    why = "run credential revoked: the owner's record was deleted"
    box.outputs = [crtsh_reply()]
    result = go(box, call(), verified(signed), run_stopped=lambda: why if box.guards else None)
    assert result.status == "refused" and result.reasons == [why] and box.cmds == []
    q = entries(osint.QUERY)[-1]
    assert q["run_stopped"] is True and "lane_stopped" not in q and q["sent"] is False and q["status"] == "refused"


@needs_opa
def test_a_halt_while_the_fetch_runs_keeps_the_queries_and_no_facts(signed, box, idle_daemons, monkeypatch):
    # A halt kills the fetcher, which still hands back what it wrote before it died. Every reply in that was parsed
    # and kept as facts and the lookup read as done, so a halted engagement gained facts after its kill switch.
    body = fixture("crtsh_example.json")

    def halted_mid_fetch(cmd, name, timeout, **_):
        box.cmds.append(cmd)
        audit.halt("lab-001", "drill", "tester")
        return subprocess.CompletedProcess(cmd, 137, crtsh_reply(body), b"")

    monkeypatch.setattr(osint.container, "_container", halted_mid_fetch)
    result = go(box, call(), verified(signed))
    assert result.status == "halted"
    assert result.reasons == ["the engagement was halted while the fetch ran; its container was killed"]
    assert result.record is None and result.facts == 0 and entries(osint.FACTS) == []
    # Every question that went out is still on the chain, with the hash of what came back (decision 0018 item 9).
    q = entries(osint.QUERY)
    assert result.queries == 1 and len(q) == 1 and q[0]["sent"] is True and q[0]["response_sha256"] == hashlib.sha256(body).hexdigest()


@needs_opa
def test_an_osint_lane_stopped_while_the_fetch_runs_reads_as_halted(signed, box):
    # A lane stop kills the lane's containers, this fetcher's among them: its output is recorded, never kept.
    box.outputs = [crtsh_reply(fixture("crtsh_example.json"))]
    result = go(box, call(), verified(signed), lane_stopped=lambda: LANE_STOP if box.cmds else None)
    assert result.status == "halted" and result.reasons == [f"{LANE_STOP}; this call's container was killed"]
    assert result.record is None and entries(osint.FACTS) == [] and entries(osint.QUERY)[0]["sent"] is True


# --- The fetcher's container and Docker's record of a memory kill in it ---------------------------
# Knight reads the fetcher container's State before it removes it (container.memory_record). Before F3.4 the lookup
# never asked the record, so a fetcher whose child the memory limit killed kept its facts.

def fetcher_state(monkeypatch, box, exit_code: int, out: bytes, inspect_exit: int = 0, counted: bool = False, count_unreadable: bool = False) -> None:
    """The fetcher exits `exit_code` with box.outputs' next reply, and the State read of its container prints `out`
    and exits `inspect_exit`; its removal is answered as dockerinfo.popen answers it. With `counted`, the fetcher's
    holder reads a risen oom_kill once the fetch has run (out-of-memory (OOM) kill, OOM-FC: MemoryRecord.counted True,
    the lost case); with `count_unreadable`, its after read answers with bytes the holder parser refuses, so the count
    cannot be read (MemoryRecord.counted None, the verdict unknown)."""
    box.fetched = False

    def fetch(cmd, name, timeout, **_):
        box.cmds.append(cmd)
        box.fetched = True
        return subprocess.CompletedProcess(cmd, exit_code, box.outputs.pop(0), b"")

    def popen(cmd, **kwargs):
        args = dockerargv.args(list(cmd)) if Path(str(cmd[0])).name == "docker" else []
        if args[:3] == ["inspect", "--format", osint.container.STATE_FORMAT]:
            return dockerinfo.Process(list(cmd), out, b"", inspect_exit, False)
        if box.fetched and args[:1] == ["exec"] and any(str(w).endswith("-holder") for w in cmd):
            if counted:
                # The after read of the fetcher's holder: the parent's oom_kill rose, a kill Docker's record did not name.
                return dockerinfo.Process(list(cmd), b"oom_kill 1\noom 1\nprocs 1\nlocalevents 0\n", b"", 0, False)
            if count_unreadable:
                # The after read answers with bytes the holder parser refuses, so the count cannot be read.
                return dockerinfo.Process(list(cmd), b"not a grammar\n", b"", 0, False)
        return dockerinfo.popen(cmd, **kwargs)

    monkeypatch.setattr(osint.container, "_container", fetch)
    monkeypatch.setattr(subprocess, "Popen", popen)


def assert_failed_with_no_facts(result, reason: str, cls: str, said: str) -> None:
    """The lookup failed with `reason` and class `cls` and kept nothing: the reply's query is on the chain with the
    hash of what came back, failed with that reason and class (F3.7), and one more query of the lookup says why
    (`said`)."""
    assert result.status == "failed" and result.reasons == [reason] and result.failure_class == cls, (result.status, result.reasons, result.failure_class)
    assert result.record is None and result.facts == 0 and result.candidates == 0 and entries(osint.FACTS) == []
    assert osint.summary("lab-001")["candidates"] == []
    asked, why = entries(osint.QUERY)
    assert asked["sent"] is True and asked["http_status"] == 200 and asked["response_sha256"] == hashlib.sha256(fixture("crtsh_example.json")).hexdigest()
    assert (asked["status"], asked["reasons"], asked.get("failure_class")) == ("failed", [reason], cls)
    assert why["status"] == "failed" and why["reasons"] == [said] and why["failure_class"] == cls and why["call_id"] == asked["call_id"]
    assert result.queries == 2


@needs_opa
@pytest.mark.parametrize("exit_code", [0, 3, 137], ids=["case-b", "case-c", "case-a"])
def test_a_fetcher_docker_recorded_a_memory_kill_in_fails_and_keeps_no_facts_whatever_it_exited(signed, box, monkeypatch, exit_code):
    # Failed before F3.4: with exit 0 the well-formed reply was parsed and its three facts kept, and the lookup read
    # done. The fetcher's parent read a clean count here, so a recorded kill is a disagreement; the call fails as the
    # tool's exit (the class of a 137), whatever it exited, and the disagreement is named in the sealed reason.
    fetcher_state(monkeypatch, box, exit_code, dockerinfo.state(exit_code, oom=True))
    box.outputs = [crtsh_reply(fixture("crtsh_example.json"))]
    result = go(box, call(), verified(signed))
    assert_failed_with_no_facts(result, run.MEM_DISAGREE, failure.TOOL, run.MEM_DISAGREE)


@needs_opa
def test_a_fetcher_whose_parent_counted_a_kill_docker_missed_fails_and_keeps_no_facts(signed, box, monkeypatch):
    # OOM-FC on the osint path (the lost case): the fetcher exits 0 with a well-formed reply and Docker records no kill,
    # but the fetcher's own parent cgroup counted an out-of-memory kill, so a child was killed for memory while it
    # fetched. Before OOM-FC this kept its facts; now the verdict is killed, the lookup fails and keeps nothing.
    fetcher_state(monkeypatch, box, 0, dockerinfo.state(0), counted=True)
    box.outputs = [crtsh_reply(fixture("crtsh_example.json"))]
    result = go(box, call(), verified(signed))
    assert_failed_with_no_facts(result, run.MEM_LOST, failure.TOOL, run.MEM_LOST)


@needs_opa
def test_a_fetcher_whose_parent_count_cannot_be_read_fails_closed_and_keeps_no_facts(signed, box, monkeypatch):
    # OOM-FC on the osint path (the unknown case): the fetcher exits 0 with a well-formed reply and Docker records no
    # kill, but the fetcher's own parent cgroup count cannot be read, so the verdict is unknown, the lookup fails closed
    # (class infra_transient) and keeps nothing; the one more query that says why names the count's own why.
    fetcher_state(monkeypatch, box, 0, dockerinfo.state(0), count_unreadable=True)
    box.outputs = [crtsh_reply(fixture("crtsh_example.json"))]
    result = go(box, call(), verified(signed))
    assert_failed_with_no_facts(result, run.MEM_NO_COUNT, failure.INFRA_TRANSIENT, f"{run.MEM_NO_COUNT} (the call's cgroup could not be read after the tool ran)")


@needs_opa
def test_a_fetcher_whose_holder_image_moved_is_not_ready_and_keeps_no_facts(signed, box, monkeypatch):
    # The osint fetcher readies the holder image too, before its claim, as it does its
    # guard (unbound on the osint path, like the guard image); a sandbox/holder/ folder changed after its hash raises
    # SourceMoved, so the lookup is not ready and keeps no facts. Replacing the osint holder readying with nothing would
    # let a changed holder run here uncaught.
    moved = "build folder holder changed after its hash was taken; nothing was built or run"

    def ensure(name, root=None, **_):
        if name == osint.container.HOLDER_FOLDER:
            raise images.SourceMoved(moved)
        return f"knight-{name}:test"

    monkeypatch.setattr("knight.images.ensure", ensure)
    result = go(box, call(), verified(signed))
    assert result.status == "failed" and result.failure_class == failure.INFRA_FATAL
    assert moved in str(result.reasons)


@needs_opa
@pytest.mark.parametrize(("out", "inspect_exit", "why"), [
    (b"", 1, "docker inspect exited with 1"),
    (b"not json", 0, "docker inspect did not print JSON"),
    (json.dumps({"state": {"Status": "exited", "ExitCode": 0}, "runtime": "runc"}).encode(), 0, "the State names no OOMKilled true or false"),
    (dockerinfo.state(5), 0, "the State's exit code is not the 0 docker run gave"),
], ids=["inspect-fails", "not-json", "field-missing", "exit-mismatch"])
def test_a_fetcher_whose_memory_record_cannot_be_read_fails_closed_and_keeps_no_facts(signed, box, monkeypatch, out, inspect_exit, why):
    # Failed before F3.4: the lookup never asked the record, so it read done with its facts kept. It fails as
    # run.execute fails a tool whose record it cannot read: the same fixed reason, class infra_transient (docker).
    fetcher_state(monkeypatch, box, 0, out, inspect_exit)
    box.outputs = [crtsh_reply(fixture("crtsh_example.json"))]
    result = go(box, call(), verified(signed))
    assert_failed_with_no_facts(result, run.MEM_NO_DOCKER, failure.INFRA_TRANSIENT, f"{run.MEM_NO_DOCKER} ({why})")


@needs_opa
def test_a_fetcher_docker_ran_with_no_record_to_read_keeps_no_facts_from_its_replies(signed, box, monkeypatch):
    # docker run's own exit with no record to read: replies, however well formed, are never kept as facts. Failed
    # before F3.4, when a 125 with replies kept its facts.
    fetcher_state(monkeypatch, box, 125, b"", inspect_exit=1)
    box.outputs = [crtsh_reply(fixture("crtsh_example.json"))]
    result = go(box, call(), verified(signed))
    assert_failed_with_no_facts(result, run.MEM_NO_DOCKER, failure.INFRA_TRANSIENT, f"{run.MEM_NO_DOCKER} (docker inspect exited with 1)")


@needs_opa
def test_a_docker_run_failure_with_no_record_and_no_reply_keeps_its_own_reason(signed, box, monkeypatch):
    # A pin, passing before and after F3.4: a refused create leaves no container, so the State read fails, and the
    # lookup keeps the failure its empty reply gives, as run.execute keeps docker run's own error (DOCKER_EXITS).
    fetcher_state(monkeypatch, box, 125, b"", inspect_exit=1)
    box.outputs = [b""]
    result = go(box, call(), verified(signed))
    assert result.status == "failed" and result.reasons == ["the fetcher exited with 125 and asked nothing"] and result.failure_class == failure.TOOL
    (q,) = entries(osint.QUERY)
    assert q["status"] == "failed" and q["reasons"] == ["the fetcher exited with 125 and asked nothing"] and entries(osint.FACTS) == []


@needs_opa
def test_a_halt_while_a_fetch_docker_recorded_a_memory_kill_in_ran_still_reads_halted(signed, box, monkeypatch, idle_daemons):
    # A pin, passing before and after F3.4: the halt is judged first, as run.execute judges it, so the lookup reads
    # halted with the reply's one query and no query of the record.
    fetcher_state(monkeypatch, box, 137, dockerinfo.state(137, oom=True))
    body = fixture("crtsh_example.json")
    box.outputs = [crtsh_reply(body)]
    fetch = osint.container._container

    def halted_mid_fetch(cmd, name, timeout, **kw):
        audit.halt("lab-001", "drill", "tester")
        return fetch(cmd, name, timeout, **kw)

    monkeypatch.setattr(osint.container, "_container", halted_mid_fetch)
    result = go(box, call(), verified(signed))
    assert result.status == "halted" and result.reasons == ["the engagement was halted while the fetch ran; its container was killed"]
    assert result.record is None and entries(osint.FACTS) == []
    (q,) = entries(osint.QUERY)
    assert result.queries == 1 and q["sent"] is True and q["response_sha256"] == hashlib.sha256(body).hexdigest()


@needs_opa
def test_an_rdap_fetch_docker_recorded_a_memory_kill_in_follows_no_redirect(signed, box, monkeypatch):
    # Failed before F3.4: the first hop's redirect was followed and the second hop's facts kept.
    fetcher_state(monkeypatch, box, 0, dockerinfo.state(0, oom=True))
    box.outputs = [
        envelope("ip 198.51.100.0/24", b"", status=302, location="https://rdap.db.ripe.net/ip/198.51.100.0/24"),
        envelope("ip 198.51.100.0/24", fixture("rdap_ip_example.json")),
    ]
    result = go(box, call(tool="rdap", kind="ip_range", subject="198.51.100.0/24"), verified(signed))
    assert result.status == "failed" and result.failure_class == failure.TOOL and len(box.cmds) == 1
    assert entries(osint.FACTS) == [] and [q["status"] for q in entries(osint.QUERY)] == ["failed", "failed"]


@needs_opa
@pytest.mark.parametrize("runtime", ["runc", "runsc"])
def test_a_clean_fetch_is_kept_only_when_it_ran_under_runc(signed, box, monkeypatch, runtime):
    # A record of no memory kill reads the same in either runtime's shape, but the fetcher's parent count is
    # trusted only under runc. The default runtime reads runc before the fetch, so it is not refused, but the
    # container's own inspect names the runtime it ran under. Under runc the clean fetch keeps its facts and one query
    # entry of the same fields and values. Under runsc the count is unknown and the lookup fails closed, keeping no
    # fact, as a record Knight cannot read does (F3.4 kept it before OOM-FC).
    fetcher_state(monkeypatch, box, 0, dockerinfo.state(0, runtime=runtime))
    body = fixture("crtsh_example.json")
    box.outputs = [crtsh_reply(body)]
    result = go(box, call(), verified(signed))
    if runtime == "runsc":
        # The osint query reason is public, so the daemon's own runtime string must not reach it
        # (sanitized tier); the reason is Knight's own fixed words and names no runtime.
        assert_failed_with_no_facts(result, run.MEM_NO_COUNT, failure.INFRA_TRANSIENT,
                                    f"{run.MEM_NO_COUNT} (the tool ran under a runtime that is not runc, so the call's cgroup count cannot be trusted)")
        assert all("runsc" not in r for r in result.reasons)
        return
    assert result.status == "done" and result.reasons == [] and result.failure_class is None, result.reasons
    assert (result.queries, result.facts, result.candidates, result.people) == (1, 3, 3, 2)
    assert [c["value"] for c in osint.summary("lab-001")["candidates"]] == ["example.com", "mail.example.com", "www.example.com"]
    (q,) = entries(osint.QUERY)
    assert {k: v for k, v in q.items() if k not in ("call_id", "daemon", "start_entry")} == {
        "run_id": "r1", "source": "crtsh", "subject_kind": "domain", "subject": "example.com", "destination": "crt.sh",
        "destination_address": PUBLIC, "question": "certificates for %.example.com", "sent": True, "status": "done", "http_status": 200,
        "started": "2026-10-16T00:00:00.000000Z", "request_bytes": 120, "response_bytes": len(body), "response_sha256": hashlib.sha256(body).hexdigest(),
        "reasons": [],
    }
    assert set(q) - {"run_id", "source", "subject_kind", "subject", "destination", "destination_address", "question", "sent", "status", "http_status",
                     "started", "request_bytes", "response_bytes", "response_sha256", "reasons"} == {"call_id", "daemon", "start_entry"}
    (facts,) = entries(osint.FACTS)
    assert facts["evidence_sha256"] == facts["record_sha256"] and result.record is not None


@needs_opa
@pytest.mark.parametrize(("record", "reply"), [
    ("clean", False), ("kill", False), ("unreadable", False), ("kill", True), ("unreadable", True),
], ids=["clean-no-reply", "kill-no-reply", "unreadable-no-reply", "kill-reply", "unreadable-reply"])
@pytest.mark.parametrize("code", [125, 126, 127])
def test_a_fetch_docker_run_ended_in_its_own_exit_never_keeps_a_fact_whatever_its_record_says(signed, box, monkeypatch, record, reply, code):
    """A pin, passing before and after F3.5, of the condition of F3.4's accepted deviation: docker run's own exits keep
    the reason _record gives an empty reply when the record cannot be read, as they do with a clean one, and such a
    lookup never ends done or keeps a fact.

    Known and not pinned: the three clean-record-with-reply shapes, a fetch whose docker run ended 125, 126 or 127
    with a clean record and a well-formed reply. Such a lookup is kept, with its facts, as every osint fetch with a
    clean record and a well-formed reply is kept today, whatever the fetcher exited, since _record reads no exit once
    a reply came back. Whether that wider rule changes is the owner's call (docs/engineering/known-gaps.md).
    """
    assert code in run.DOCKER_EXITS
    out, inspect_exit = {"clean": (dockerinfo.state(code), 0), "kill": (dockerinfo.state(code, oom=True), 0), "unreadable": (b"", 1)}[record]
    fetcher_state(monkeypatch, box, code, out, inspect_exit)
    box.outputs = [crtsh_reply(fixture("crtsh_example.json")) if reply else b""]
    result = go(box, call(), verified(signed))
    if record == "kill":
        reason, cls = run.MEM_DISAGREE, failure.TOOL
    elif reply:
        reason, cls = run.MEM_NO_DOCKER, failure.INFRA_TRANSIENT
    else:
        # The one place an unread record does not change the reason: it is the clean record's.
        reason, cls = f"the fetcher exited with {code} and asked nothing", failure.TOOL
    assert (result.status, result.reasons, result.failure_class) == ("failed", [reason], cls)
    assert result.record is None and result.facts == 0 and result.candidates == 0 and entries(osint.FACTS) == []
    assert osint.summary("lab-001")["candidates"] == []
    # The lookup's last query says why it failed; a reply's own query keeps what came back.
    assert entries(osint.QUERY)[-1]["status"] == "failed"


@needs_opa
@pytest.mark.parametrize("code", [125, 126, 127])
@pytest.mark.parametrize("started", [True, False], ids=["started", "never-started"])
def test_a_fetcher_docker_exit_with_an_unknown_verdict_follows_whether_its_container_started(signed, box, monkeypatch, started, code):
    # Failed first for the started half: a fetcher whose container started and exited 125 to
    # 127 itself, with an unknown verdict (count unreadable) and no reply, fails closed with the verdict's reason like a
    # tool call, where before it kept _record's "asked nothing" tool failure because the exit was a docker run exit. One
    # whose create docker could not start (never-started State, a real daemon's "created"/zero StartedAt) keeps that
    # carve-out, as a record Knight cannot read does. osint.py's guard reads run._docker_own, so only a started exit
    # leaves the fail-closed path; this pins both halves, a readable never-started State included.
    assert code in run.DOCKER_EXITS
    fetcher_state(monkeypatch, box, code, dockerinfo.state(code, started=started), count_unreadable=True)
    box.outputs = [b""]
    result = go(box, call(), verified(signed))
    reason, cls = (run.MEM_NO_COUNT, failure.INFRA_TRANSIENT) if started else (f"the fetcher exited with {code} and asked nothing", failure.TOOL)
    assert (result.status, result.reasons, result.failure_class) == ("failed", [reason], cls)
    assert result.record is None and result.facts == 0 and entries(osint.FACTS) == []
    assert entries(osint.QUERY)[-1]["status"] == "failed"


# --- No query of a fetch Docker recorded a memory kill in, or whose record cannot be read, reads done ---
# Before F3.7 _record wrote each HTTP 200 reply's query done before the record was judged, and only one more query
# named the kill or the unread record. Three paths left that done query as the lookup's only record: the halt or lane
# stop branch, a crash before the query naming the record, and an engagement close landing before it.

MEMORY_RECORDS = {"kill": (dockerinfo.state(0, oom=True), 0), "unreadable": (b"not json", 0)}


class DiedBeforeTheRecordsQuery(Exception):
    """Stands in for the lookup's process dying once the replies' queries are written."""


def judged(record: str) -> tuple[str, str]:
    """The reason and the class each reply query of a fetch with `record` carries: run.execute's for a tool."""
    if record == "kill":
        return run.MEM_DISAGREE, failure.TOOL
    return run.MEM_NO_DOCKER, failure.INFRA_TRANSIENT


def records_query(data: dict[str, object]) -> bool:
    """Whether a query the lookup writes is the one naming the record: failed, of no question."""
    return data.get("question") is None and data.get("status") == "failed"


def assert_no_query_reads_done(record: str, body: bytes, raw: bool = True) -> None:
    """No query of the lookup reads done; the reply's query names the record's reason and class and keeps the hash
    and the size of what came back, keep_raw kept the body (read back when `raw`), and no fact was kept."""
    reason, cls = judged(record)
    queries = entries(osint.QUERY)
    assert queries and "done" not in [q["status"] for q in queries], [q["status"] for q in queries]
    asked = queries[0]
    assert (asked["question"], asked["status"], asked["reasons"], asked.get("failure_class")) == ("certificates for %.example.com", "failed", [reason], cls)
    digest = hashlib.sha256(body).hexdigest()
    assert asked["sent"] is True and asked["http_status"] == 200 and asked["response_sha256"] == digest and asked["response_bytes"] == len(body)
    assert not raw or osint.read_raw("lab-001", digest) == body
    assert entries(osint.FACTS) == [] and osint.summary("lab-001")["candidates"] == []
    # The query reconcile settles the lookup from (reconcile._outcome, the last naming its start) is not done either.
    last = reconcile._outcome(audit.read("lab-001"), asked["start_entry"])
    assert last is not None and last["data"]["status"] != "done"


@needs_opa
@pytest.mark.parametrize("record", sorted(MEMORY_RECORDS))
@pytest.mark.parametrize("stop", ["halt", "lane-stop"])
def test_a_halt_or_lane_stop_after_a_memory_killed_or_unreadable_fetch_leaves_no_query_done(signed, box, monkeypatch, idle_daemons, record, stop):
    # Failed before F3.7: the halt or lane stop branch returned before the query naming the record, so the reply's
    # query, written done, was the lookup's only record.
    out, inspect_exit = MEMORY_RECORDS[record]
    fetcher_state(monkeypatch, box, 0, out, inspect_exit)
    body = fixture("crtsh_example.json")
    box.outputs = [crtsh_reply(body)]
    stops = {}
    if stop == "halt":
        fetch = osint.container._container

        def halted_mid_fetch(cmd, name, timeout, **kw):
            audit.halt("lab-001", "drill", "tester")
            return fetch(cmd, name, timeout, **kw)

        monkeypatch.setattr(osint.container, "_container", halted_mid_fetch)
    else:
        stops["lane_stopped"] = lambda: LANE_STOP if box.cmds else None
    result = go(box, call(), verified(signed, keep_raw=True), **stops)
    assert result.status == "halted" and result.queries == 1 and result.record is None and result.facts == 0
    assert_no_query_reads_done(record, body)


@needs_opa
@pytest.mark.parametrize("record", sorted(MEMORY_RECORDS))
def test_a_crash_before_the_query_naming_the_record_leaves_no_query_done(signed, box, monkeypatch, record):
    # Failed before F3.7: a crash after the reply's query and before the one naming the record left the done query as
    # the start's last, so reconcile would settle the lookup from it.
    out, inspect_exit = MEMORY_RECORDS[record]
    fetcher_state(monkeypatch, box, 0, out, inspect_exit)
    body = fixture("crtsh_example.json")
    box.outputs = [crtsh_reply(body)]
    write = osint._query

    def dies_first(c, **data):
        if records_query(data):
            raise DiedBeforeTheRecordsQuery
        return write(c, **data)

    monkeypatch.setattr(osint, "_query", dies_first)
    with pytest.raises(DiedBeforeTheRecordsQuery):
        go(box, call(), verified(signed, keep_raw=True))
    assert len(entries(osint.QUERY)) == 1
    assert_no_query_reads_done(record, body)


@needs_opa
@pytest.mark.parametrize("record", sorted(MEMORY_RECORDS))
def test_an_engagement_close_before_the_query_naming_the_record_leaves_no_query_done(signed, box, monkeypatch, record):
    # Failed before F3.7: a close that landed after the reply's done query made audit.not_closed refuse the query
    # naming the record, so the done query stayed the lookup's only record.
    out, inspect_exit = MEMORY_RECORDS[record]
    fetcher_state(monkeypatch, box, 0, out, inspect_exit)
    body = fixture("crtsh_example.json")
    box.outputs = [crtsh_reply(body)]
    write = osint._query
    kept: list[bytes] = []

    def closed_first(c, **data):
        if records_query(data):
            # A closed engagement opens no evidence, so the raw body is read back just before the close lands.
            kept.append(osint.read_raw("lab-001", hashlib.sha256(body).hexdigest()))
            audit.append("lab-001", audit.CLOSED, {"engagement": "lab-001"})
        return write(c, **data)

    monkeypatch.setattr(osint, "_query", closed_first)
    with pytest.raises(audit.AuditError, match="was closed at audit chain entry"):
        go(box, call(), verified(signed, keep_raw=True))
    assert len(entries(osint.QUERY)) == 1 and entries(audit.CLOSED) and kept == [body]
    assert_no_query_reads_done(record, body, raw=False)


@needs_opa
@pytest.mark.parametrize("http", [200, 404])
def test_a_clean_fetch_keeps_its_queries_hashes_and_raw_bodies_as_they_were(signed, box, monkeypatch, http):
    # A pin, passing before and after F3.7: a clean record leaves every query field, every hash the facts record names
    # and every raw body keep_raw kept exactly as at 06e974dd.
    fetcher_state(monkeypatch, box, 0, dockerinfo.state(0))
    body = fixture("crtsh_example.json") if http == 200 else b"not found"
    box.outputs = [envelope("certificates for %.example.com", body, status=http)]
    result = go(box, call(), verified(signed, keep_raw=True))
    digest = hashlib.sha256(body).hexdigest()
    (q,) = entries(osint.QUERY)
    assert {k: v for k, v in q.items() if k not in ("call_id", "daemon", "start_entry")} == {
        "run_id": "r1", "source": "crtsh", "subject_kind": "domain", "subject": "example.com", "destination": "crt.sh",
        "destination_address": PUBLIC, "question": "certificates for %.example.com", "sent": True, "status": "done" if http == 200 else "failed",
        "http_status": http, "started": "2026-10-16T00:00:00.000000Z", "request_bytes": 120, "response_bytes": len(body), "response_sha256": digest,
        "reasons": [] if http == 200 else ["HTTP 404"],
    }
    assert osint.read_raw("lab-001", digest) == body
    assert len(list((osint.engagement_dir("lab-001") / "raw").iterdir())) == 1
    if http == 200:
        assert (result.status, result.facts, result.queries) == ("done", 3, 1)
        (rec,) = osint.records("lab-001")
        seq = next(e["seq"] for e in audit.read("lab-001") if e["kind"] == osint.QUERY)
        assert {json.dumps(p, sort_keys=True) for f in rec["facts"] for p in f["provenance"]["queries"]} == {
            json.dumps({"question": "certificates for %.example.com", "response_sha256": digest, "audit_seq": seq}, sort_keys=True)}
    else:
        assert (result.status, result.facts, result.queries, result.reasons) == ("failed", 0, 1, ["certificates for %.example.com: HTTP 404"])
        assert entries(osint.FACTS) == []


@needs_opa
def test_an_rdap_redirect_asks_the_run_stop_again(signed, box):
    # A redirect is a second call through execute, and it dropped any stop the first call was given.
    box.outputs = [
        envelope("ip 198.51.100.0/24", b"", status=302, location="https://rdap.db.ripe.net/ip/198.51.100.0/24"),
        envelope("ip 198.51.100.0/24", fixture("rdap_ip_example.json")),
    ]
    result = go(box, call(tool="rdap", kind="ip_range", subject="198.51.100.0/24"), verified(signed), run_stopped=lambda: RUN_STOP if box.cmds else None)
    assert result.status == "refused" and result.reasons == [RUN_STOP]
    assert len(box.cmds) == 1 and box.resolved == ["rdap.arin.net"]
    q = entries(osint.QUERY)[-1]
    assert q["destination"] == "rdap.db.ripe.net" and q["run_stopped"] is True and q["sent"] is False


@needs_opa
@pytest.mark.parametrize("lost", ["the_replys_query", "the_stops_entry"])
def test_a_source_that_answered_429_is_asked_nothing_more_though_the_chain_took_no_entry_of_it(signed, box, monkeypatch, lost):
    # The entry was the stop. When the chain took none, the run's next lookup asked that source again.
    real, full = audit.append, [1]

    def append(engagement, kind, data, *args, **kwargs):
        if full and (kind == osint.STOPPED if lost == "the_stops_entry" else kind == osint.QUERY and data.get("http_status") == 429):
            raise OSError(28, "No space left on device")
        return real(engagement, kind, data, *args, **kwargs)

    monkeypatch.setattr(audit, "append", append)
    box.outputs = [envelope("certificates for %.example.com", b"", status=429), envelope("certificates for %.example.com", b"[]")]
    with pytest.raises(OSError, match="No space left"):
        go(box, call(), verified(signed))
    full.clear()
    assert entries(osint.STOPPED) == [] and len(box.cmds) == 1
    again = go(box, call(), verified(signed))
    assert again.status == "refused" and "answered HTTP 429 earlier in run r1" in again.reasons[0] and len(box.cmds) == 1
    assert entries(osint.QUERY)[-1]["source_stopped"] is True
    # Another run asks it, as before.
    assert go(box, call(run_id="r2"), verified(signed)).status == "done"


@needs_opa
@pytest.mark.parametrize("meanwhile", [False, True])
def test_a_refusal_that_follows_a_source_stop_is_marked_as_one(signed, box, meanwhile):
    # A run credential counts refusals at renewal, and one that only follows the source's own 403 or 429 is no
    # target's doing. With no mark the chain could not tell it from a refusal the gate made. With `meanwhile` the
    # stop lands from another process after the first check and is found again inside the source lock.
    def resolver(host):
        if meanwhile:
            audit.append("lab-001", osint.STOPPED, {"run_id": "r1", "source": "crtsh", "http_status": 429})
        return PUBLIC

    if not meanwhile:
        box.outputs = [envelope("certificates for %.example.com", b"", status=429)]
        assert go(box, call(), verified(signed)).stopped == 429
    result = osint.execute(call(), verified(signed), resolver=resolver, sleep=box.sleeps.append)
    assert result.status == "refused" and "stopped for the rest of the run" in result.reasons[0]
    assert len(box.cmds) == (0 if meanwhile else 1)
    q = entries(osint.QUERY)
    assert q[-1].get("source_stopped") is True and all("source_stopped" not in x for x in q[:-1])


@needs_opa
def test_a_run_stopped_while_the_fetch_runs_keeps_what_it_found(signed, box):
    # Guards against stopping too much: calls already running their tool finish (decision 0016 point 6), so a run
    # stop is not asked once the fetch is under way. Only a halt or a lane stop kills a running container.
    box.outputs = [crtsh_reply(fixture("crtsh_example.json"))]
    result = go(box, call(), verified(signed), run_stopped=lambda: RUN_STOP if box.cmds else None)
    assert result.status == "done" and result.facts == 3 and len(entries(osint.FACTS)) == 1


@needs_opa
def test_stop_hooks_that_report_no_stop_leave_the_lookup_and_its_queries_as_they_were(signed, box):
    # Guards against stopping too much: hooks that report nothing change nothing, and a mark is written only when
    # set, so every query entry keeps the shape the osint parity chain holds.
    box.outputs = [crtsh_reply(fixture("crtsh_example.json"))]
    result = go(box, call(), verified(signed), lane_stopped=lambda: None, run_stopped=lambda: None)
    assert result.status == "done" and result.facts == 3
    q = entries(osint.QUERY)
    assert len(q) == 1 and not MARKS & set(q[0])


# --- Lookups run under the run credential -----------------------------------------
# Each test below failed before its fix.


@needs_opa
@pytest.mark.parametrize("shape", ["link_to_nowhere", "link_loop", "entry_then_link_to_nowhere"])
def test_a_closed_marker_that_is_a_link_put_there_mid_batch_stops_the_next_lookup_before_its_lane(signed, box, monkeypatch, shape):
    # The closed marker put there mid-batch as a link Knight cannot follow, by a first item that ends done, so
    # nothing but the dispatcher's own check before the lane stands between the marker and the next item, a real
    # lookup. audit.halted looks at the marker and never follows it, so the run credential is revoked, the lookup
    # never reaches its lane and nothing is fetched. The refusal's own query is refused by the closed chain
    # (audit.not_closed), which is the AuditError the batch stops on. In an older Knight, where halted asked
    # `.exists()`, the same lookup ran its fetch and was recorded done.
    # The third case is a pin: the chain's engagement_closed entry and then the link. The older Knight refused
    # the lookup there already, by the entry and inside its lane; it stays refused, and now before the lane.
    box.outputs = [crtsh_reply()]
    marker = audit.closed_path("lab-001")
    entered: list[str] = []
    real = osint.execute

    def marked(c, *a, **k):
        if shape == "entry_then_link_to_nowhere":
            audit.append("lab-001", audit.CLOSED, {"operator": "operator-1"})
        marker.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(marker if shape == "link_loop" else marker.parent / "nowhere", marker)
        return run.Result("done", dict(c))

    def lane(c, *a, **k):
        entered.append(c["run_id"])
        return real(c, *a, **k)

    monkeypatch.setattr(run, "execute", marked)
    monkeypatch.setattr(osint, "execute", lane)
    first = {"engagement": "lab-001", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": "a.lab.test"}
    results = dispatch.execute_many([first, call(run_id="r1")], verified(signed), signed[1], workers=1)
    assert marker.is_symlink() and not marker.exists()
    assert entered == [] and box.cmds == [] and box.guards == [] and len(box.outputs) == 1
    assert [r.status for r in results] == ["done", "refused"]
    assert results[1].reasons == ["not run: the dispatcher stopped (a worker raised AuditError)"]
    closed = [audit.CLOSED] if shape == "entry_then_link_to_nowhere" else []
    assert [e["kind"] for e in audit.read("lab-001")] == ["credential_issue", *closed, "credential_revoke"]


def private_dns(host, port, **kwargs):
    """The system resolver poisoned: every name answers with a private address."""
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", port))]


@needs_opa
def test_three_poisoned_osint_destinations_pause_the_run_and_revoke_its_credential(signed, box, monkeypatch):
    # A lookup's destination address comes from DNS, which whoever answers for a source's name can point anywhere. Three
    # lookups the gate refuses for it are the burst the injection pause exists for (decision 0016 point 6). The
    # dispatcher handed every lookup to run.execute, so each was refused as "RunError: call is missing target", none
    # was counted, and the run went on. The fourth lookup is refused by the pause and recorded as following it.
    monkeypatch.setattr(osint.socket, "getaddrinfo", private_dns)
    box.outputs = [crtsh_reply()]
    calls = [call(run_id="r1") for _ in range(4)]
    results = dispatch.execute_many(calls, verified(signed), signed[1], workers=1)
    assert results.paused is not None and results.paused.startswith(dispatch.PAUSED)
    assert [r.status for r in results] == ["refused"] * 4
    assert all(r.gate_refused and "not a public address" in " ".join(r.reasons) for r in results[:3])
    assert results[3].reasons[0].startswith(dispatch.PAUSED)
    assert box.cmds == [] and box.guards == [] and box.sleeps == []
    kinds = [e["kind"] for e in audit.read("lab-001")]
    assert kinds[0] == "credential_issue" and "injection_suspected" in kinds and "credential_revoke" in kinds
    q = entries(osint.QUERY)
    assert len(q) == 4 and q[3]["run_stopped"] is True and all("run_stopped" not in x for x in q[:3])


@needs_opa
def test_a_refused_lookup_counts_at_renewal_and_a_source_stop_does_not(signed, box):
    # The run credential revokes a run at its next renewal after any refused call, and it counted only `call` entries,
    # so a lookup refused for a poisoned address never stopped a batch. A refusal that only follows the source's own
    # 403 or 429 is bookkeeping, like a lost plan claim, and stays uncounted.
    s = verified(signed)
    cred = credential.RunCredential("lab-001", {"r1"}, lambda: s, s)
    assert go(box, call(), s, address="10.0.0.5").status == "refused"
    assert cred._refused_since_renewal() == 1
    box.outputs = [envelope("certificates for %.example.com", b"", status=429)]
    assert go(box, call(), s).stopped == 429
    again = go(box, call(), s)
    assert again.status == "refused" and entries(osint.QUERY)[-1]["source_stopped"] is True
    assert cred._refused_since_renewal() == 1
    assert not cred.renew() and cred.revoked_reason == "1 refused calls since the last renewal"


@pytest.mark.parametrize(("stop_lane", "run_wide"), [(True, False), (False, True), (False, False)])
def test_a_lookup_the_gate_refuses_carries_the_gates_verdicts(signed, box, monkeypatch, stop_lane, run_wide):
    # The dispatcher reads gate_refused, run_wide and stop_lane off every result to stop a lane or count toward the
    # pause, and osint.Result had none of them, so handing it a lookup as the result was would have raised
    # AttributeError there and stopped every worker. A refusal at a flagged decoy also carries `decoy` on its query,
    # as a call's record does, or the renewal would revoke the whole run for a stop meant for one lane (docs/lessons.md I3).
    verdict = gate.Decision(False, ["destination refused"], stop_lane=stop_lane, run_wide=run_wide)
    monkeypatch.setattr(osint.gate, "ask", lambda c, s: verdict)
    result = go(box, call(), verified(signed))
    q = entries(osint.QUERY)[-1]
    assert q.get("decoy") is (True if stop_lane else None)
    carried = {k: getattr(result, k, None) for k in ("gate_refused", "stop_lane", "run_wide")}
    assert result.status == "refused" and carried == {"gate_refused": True, "stop_lane": stop_lane, "run_wide": run_wide}
    assert box.cmds == [] and "resolved" not in box.__dict__


def test_a_decoy_lookup_tells_its_caller_before_its_query_is_written_and_keeps_the_stop(signed, box, monkeypatch):
    # As run.execute: the query was written first, and one that could not be written lost the lane stop.
    monkeypatch.setattr(osint.gate, "ask", lambda c, s: gate.Decision(False, ["decoy"], stop_lane=True))
    told = []
    result = go(box, call(), verified(signed), at_decoy=lambda: told.append(audit.chain_path("lab-001").exists() and len(entries(osint.QUERY))))
    assert told in ([False], [0]) and result.queries == 1 and entries(osint.QUERY)[-1]["decoy"] is True

    def held(*args, **kwargs):
        raise audit.LockTimeout("the lock KNIGHTCANARY749")

    monkeypatch.setattr(osint, "_query", held)
    kept = go(box, call(run_id="r2"), verified(signed), at_decoy=lambda: told.append(2))
    assert told[-1] == 2 and len(told) == 2 and (kept.status, kept.stop_lane, kept.failure_class, kept.queries) == ("refused", True, "decoy", 0)
    assert kept.reasons == ["decoy", "the lock KNIGHTCANARY749"]
    # Any other error's text can quote what a source wrote, so its type name stands for it.
    assert run.refusal_unwritten(ValueError("KNIGHTCANARY749")) == "the refusal could not be recorded: ValueError"
    with pytest.raises(audit.LockTimeout):
        go(box, call(run_id="r3"), verified(signed))


def test_a_lookup_a_target_caused_the_refusal_of_is_returned_though_its_query_cannot_be_written(signed, box, monkeypatch):
    # As run.execute: the dispatcher counts it toward the pause, and an error raised in its place is not counted.
    monkeypatch.setattr(osint.gate, "ask", lambda c, s: gate.Decision(False, ["not in scope"]))

    def held(*args, **kwargs):
        raise audit.LockTimeout("the lock KNIGHTCANARY751")

    monkeypatch.setattr(osint, "_query", held)
    told = []
    result = go(box, call(), verified(signed), at_decoy=lambda: told.append(1))
    assert (result.status, result.failure_class, result.stop_lane, result.queries) == ("refused", "target_caused", False, 0) and told == []
    assert result.reasons == ["not in scope", "the lock KNIGHTCANARY751"]
    with pytest.raises(audit.LockTimeout):
        go(box, call(run_id="r2"), verified(signed))


@pytest.mark.parametrize("failure_class", [None, "infra_transient"])
def test_a_decoy_lookup_the_gate_gives_no_answer_about_stops_its_lane_and_says_why(signed, box, monkeypatch, failure_class):
    # Fail-open D3: osint.refuse_gate dropped the lane stop of a decision that carries a failure class, and the query
    # did not say the gate gave no answer. Failed before its fix.
    why = "x; the gate could not answer its fixed health question either, so Knight's own gate is down and this refusal is not counted"
    verdict = gate.Decision(False, ["destination refused"], stop_lane=True, failure_class=failure_class, no_answer=why)
    monkeypatch.setattr(osint.gate, "ask", lambda c, s: verdict)
    result = go(box, call(), verified(signed))
    q = entries(osint.QUERY)[-1]
    assert (result.status, result.stop_lane, result.failure_class) == ("refused", True, "decoy")
    assert q["decoy"] is True and q["failure_class"] == "decoy" and q["gate_no_answer"] == why
    assert box.cmds == []
    # The result carries no_answer too, for the operator's terminal alone. Failed before the fix.
    assert result.gate_no_answer == why and result.reasons == ["destination refused"]


@pytest.mark.parametrize("down", [False, True])
def test_knight_osint_run_says_when_the_gate_was_down_at_a_decoy_lookup(signed, box, monkeypatch, capsys, down):
    # A decoy lookup refused while the gate was down printed the decoy words alone, so the operator
    # read a working gate. The down line follows them now, and only then. The down case failed before the fix. The
    # False case pins that no down line is printed for a gate that is up; it fails on fb2c64b8 only because its stub
    # needs Decision.no_answer, which that commit lacks.
    why = "x" + (gate.DOWN if down else "")
    verdict = gate.Decision(False, ['subject "example.com" is flagged as a decoy in the scope, so the OSINT lane stops'], stop_lane=True, no_answer=why)
    monkeypatch.setattr(osint.gate, "ask", lambda c, s: verdict)
    path, public = signed
    argv = ["osint", "run", "--scope", str(path), "--pub", str(public), "--run-id", "r1", "--source", "crtsh", "--kind", "domain", "--subject", "example.com"]
    assert cli.main(argv) == 2
    out = capsys.readouterr().out
    assert out.startswith(f"refused\n  - {verdict.reasons[0]}\n")
    assert ("the gate could not answer its fixed health question, so Knight's own gate is down\n" in out) is down
    assert box.cmds == []


@needs_opa
@pytest.mark.parametrize("ends", ["done", "failed"])
def test_knight_osint_run_prints_a_lookup_that_was_not_refused_with_no_down_line(signed, box, monkeypatch, capsys, ends):
    # D3's osint.py mutation pass at a0a401d3, survivor osint.py:317 (the Result's gate_no_answer field deleted):
    # knight osint run reads the field on every result, and only a refusal sets it, so a lookup that ended done, or
    # failed after its fetch, would raise instead of printing. The stand-in resolver reaches the real execute through
    # the module attribute cli calls.
    if ends == "done":
        box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    else:
        box.outputs = [b"not json\n"]
    execute = osint.execute
    monkeypatch.setattr(osint, "execute", lambda c, s, **kw: execute(c, s, resolver=lambda host: PUBLIC, sleep=box.sleeps.append, **kw))
    path, public = signed
    argv = ["osint", "run", "--scope", str(path), "--pub", str(public), "--run-id", "r1", "--source", "crtsh", "--kind", "domain", "--subject", "example.com"]
    code = cli.main(argv)
    out = capsys.readouterr().out
    assert out.startswith(f"{ends}\n"), out
    assert gate.DOWN_LINE not in out
    assert len(box.cmds) == 1 and entries(osint.QUERY)[-1]["status"] == ends
    assert (code == 0) is (ends == "done")


def test_knight_osint_run_asks_nothing_under_a_scope_signed_as_halted_while_it_waited(signed, box, monkeypatch, capsys):
    # A lone lookup waits for its source's rate limit under the scope it read at its start, and never looked at the file again.
    path, public = signed
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    execute = osint.execute

    def resolver(host):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        doc["scope"]["halted"] = True
        path.write_text(yaml.safe_dump(doc), encoding="utf-8")
        scope.sign(path, path.parent / "op.key")
        return PUBLIC

    monkeypatch.setattr(osint, "execute", lambda c, s, **kw: execute(c, s, resolver=resolver, sleep=box.sleeps.append, **kw))
    code = cli.main(["osint", "run", "--scope", str(path), "--pub", str(public), "--run-id", "r1", "--source", "crtsh", "--kind", "domain", "--subject", "example.com"])
    assert code == 2 and capsys.readouterr().out.startswith("refused\n") and box.cmds == [] and entries("call_started") == []


@pytest.mark.parametrize("ask", ["first", "second"])
def test_a_lookup_that_is_no_decoy_on_a_down_gate_is_not_counted_against_its_target(signed, box, monkeypatch, ask):
    # D3's osint.py mutation pass at a0a401d3, survivor osint.py:1310 (the return in refuse_gate's failure_class
    # branch deleted): a lookup that is no decoy, refused because the gate is down at its first ask or its second,
    # would fall through to the gate's ordinary refusal, classed target_caused and counted as the gate's. It stays
    # infra_transient, not the gate's refusal, and stops no lane.
    down = gate.Decision(False, ["x" + gate.DOWN], failure_class="infra_transient")
    asks: list[dict] = []

    def ask_gate(c, s):
        asks.append(c)
        return down if ask == "first" or "destination_address" in c else gate.Decision(True, [])

    monkeypatch.setattr(osint.gate, "ask", ask_gate)
    result = go(box, call(), verified(signed))
    assert len(asks) == (1 if ask == "first" else 2)
    assert (result.status, result.failure_class, result.gate_refused, result.stop_lane) == ("refused", "infra_transient", False, False)
    assert result.failure_class != "target_caused" and result.reasons == down.reasons
    q = entries(osint.QUERY)[-1]
    assert (q["status"], q["failure_class"], q.get("decoy")) == ("refused", "infra_transient", None)
    assert box.cmds == []


@needs_opa
@pytest.mark.parametrize("ask", ["first", "second"])
def test_an_osint_decoy_the_gate_gives_no_answer_about_stops_its_lane_as_an_answered_one_does(signed, box, monkeypatch, ask):
    # Fail-open D3 in the OSINT lane: with no answer at the first ask, about a decoy subject, or at the second, about a
    # decoy destination address, the lookup was refused with no lane stop and its query read decoy False. Each is
    # held to the answered gate's refusal of the same lookup. Failed before the fix.
    s = verified(signed)
    s["flagged_decoys"], s["resolved"] = ["example.com"] if ask == "first" else [PUBLIC], {"example.com": []}
    answered = go(box, call(run_id="r0"), s)
    real = gate._evaluate

    def evaluate(command, root, c, verified_scope, catalog=None):
        if c is not gate.HEALTH_CALL and (ask == "first" or "destination_address" in c):
            raise gate._NoAnswer("x")
        return real(command, root, c, verified_scope, catalog)

    monkeypatch.setattr(gate, "_evaluate", evaluate)
    unanswered = go(box, call(run_id="r1"), s)
    for result in (answered, unanswered):
        assert (result.status, result.stop_lane, result.failure_class) == ("refused", True, "decoy"), result.reasons
    assert unanswered.reasons == answered.reasons and len(answered.reasons) == 1
    first, second = entries(osint.QUERY)[-2:]
    assert first["decoy"] is second["decoy"] is True and first["failure_class"] == second["failure_class"] == "decoy"
    assert "gate_no_answer" not in first and second["gate_no_answer"] == "x"
    # Nothing sent either time; the destination was looked up only when the first ask passed.
    assert box.cmds == [] and box.guards == [] and box.__dict__.get("resolved", []) == ([] if ask == "first" else ["crt.sh", "crt.sh"])


# --- Every docker command names its daemon ----------------------------------------
# Each test below failed before its fix.


@needs_opa
def test_a_lookup_whose_daemon_cannot_be_named_fails_with_its_query_recorded(signed, box, monkeypatch):
    # The lane reached the backend outside its refusal, so a daemon Knight could not name ended the lookup with a
    # traceback and no osint_query entry, though every query is recorded (decision 0018 item 9).
    def broken(path=None):
        raise daemons.DaemonError("`docker` is not on PATH; install Docker or start Docker Desktop, then run knight doctor")

    monkeypatch.setattr(daemons, "lanes", broken)
    result = go(box, call(), verified(signed))
    assert result.status == "failed" and result.reasons == ["`docker` is not on PATH; install Docker or start Docker Desktop, then run knight doctor"]
    q = entries(osint.QUERY)[-1]
    assert q["status"] == "failed" and q["reasons"] == result.reasons and q["sent"] is False
    assert box.cmds == [] and box.guards == []


# --- Each lookup reads its daemon's identity --------------------------------------
# Each test below failed before its fix.

DAEMON = {"name": "test", "host": dockerinfo.HOST, "id": "test-daemon"}
ROOTFUL = f"exploit class work needs a rootless runtime: the Docker daemon test at {dockerinfo.HOST} is rootful"


@pytest.fixture
def exploit_source(monkeypatch):
    """crt.sh's profile marked exploit class, with the gate stubbed to let it through: no real osint source can be exploit class (catalog, check_repo and gate all say recon)."""
    data = dict(profile.load("osint", "crtsh").data, **{"class": "exploit"})
    real_load = profile.load
    monkeypatch.setattr(profile, "load", lambda lane, tool, root=None, catalog_profile=None: profile.Profile(data) if (lane, tool) == ("osint", "crtsh") else real_load(lane, tool, root, catalog_profile))
    monkeypatch.setattr(osint.gate, "ask", lambda call, s: osint.gate.Decision(True, []))


@needs_opa
def test_every_lookup_records_the_daemon_its_fetcher_ran_on(signed, box):
    # No query or facts record said which daemon ran the fetcher, so a halt could not tell whether it reached the
    # lookup, and facts could not be traced to the daemon that fetched them.
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    assert go(box, call(), verified(signed)).status == "done"
    (q,) = entries(osint.QUERY)
    assert q.get("daemon") == DAEMON
    assert osint.records("lab-001")[0].get("daemon") == DAEMON
    # A lookup refused before its daemon was asked names none: the field is there only once the lane reached one.
    assert go(box, call(subject="unlisted.example"), verified(signed)).status == "refused"
    assert "daemon" not in entries(osint.QUERY)[-1]


@needs_opa
def test_a_lookup_whose_daemon_does_not_answer_fails_before_the_wait_with_its_query_recorded(signed, box, real_identity, monkeypatch):
    # Nothing asked the daemon before the rate wait, so a lookup waited out its source's interval and only then
    # found no daemon behind the socket, at its guard, with no word of which daemon that was.
    # The first lookup of a fresh home owes no wait, so `sleeps == []` held wherever the question sat.
    # One lookup stamps crt.sh first, so the one under test owes its 12 second wait and would show it.
    monkeypatch.setattr(subprocess, "Popen", dockerinfo.Info(dockerinfo.reply("test-daemon")))
    box.outputs = [crtsh_reply()]
    assert go(box, call(run_id="r0"), verified(signed)).status == "done"
    lock = run.knight_home() / "osint-locks" / "crtsh.lock"
    stamped = lock.read_text()
    cannot = f"Cannot connect to the Docker daemon at {dockerinfo.HOST}. Is the docker daemon running?"
    monkeypatch.setattr(subprocess, "Popen", dockerinfo.Info(b"", f"{cannot}\n".encode(), 1))
    result = go(box, call(), verified(signed))
    why = f"the Docker daemon test at {dockerinfo.HOST} did not answer: {cannot}"
    assert result.status == "failed" and result.reasons == [why]
    q = entries(osint.QUERY)[-1]
    assert q["status"] == "failed" and q["reasons"] == [why] and q["sent"] is False and "daemon" not in q
    # No wait, no guard and no fetch beyond the first lookup's, and the source lock stamps no second send.
    assert len(box.cmds) == 1 and len(box.guards) == 2 and box.sleeps == [] and lock.read_text() == stamped


@needs_opa
def test_a_lookup_whose_daemon_was_replaced_while_it_ran_keeps_its_start_open(signed, box, monkeypatch):
    # The removals are answered by a daemon that never had the fetcher, so they confirm nothing about it.
    real = osint.container.Docker.identity
    monkeypatch.setattr(osint.container.Docker, "identity", lambda self: {**real(self), "id": "another-1"} if box.cmds else real(self))
    box.outputs = [crtsh_reply()]
    assert go(box, call(), verified(signed)).status == "done"
    q = entries(osint.QUERY)[-1]
    assert q["unstopped"] is True and "is no longer the daemon the call started on" in q["cleanup"]
    assert len(audit.open_starts(audit.read("lab-001"))) == 1


def test_exploit_class_osint_work_needs_a_rootless_runtime(signed, box, exploit_source, monkeypatch):
    # osint never asked the runtime, so a source that became exploit class would run on a rootful daemon with no
    # refusal and no override on record (decision 0007). It follows run's rule, with no override for a lookup.
    # A first lookup owes no wait, so the refusal is checked on a source a rootless run stamped first.
    rootless = {**DAEMON, "rootless": True, "version": "28.5.1"}
    monkeypatch.setattr(osint.container.Docker, "identity", lambda self: rootless)
    box.outputs = [crtsh_reply(), crtsh_reply()]
    assert go(box, call(run_id="r0"), verified(signed)).status == "done"
    lock = run.knight_home() / "osint-locks" / "crtsh.lock"
    stamped = lock.read_text()
    monkeypatch.setattr(osint.container.Docker, "identity", lambda self: {**rootless, "rootless": False})
    result = go(box, call(), verified(signed))
    assert result.status == "refused" and result.reasons == [ROOTFUL]
    assert len(box.cmds) == 1 and len(box.guards) == 2 and box.sleeps == [] and lock.read_text() == stamped
    q = entries(osint.QUERY)[-1]
    assert q["status"] == "refused" and q["sent"] is False and q.get("daemon") == DAEMON
    # The same lookup on a daemon that reports rootless runs, after its wait.
    monkeypatch.setattr(osint.container.Docker, "identity", lambda self: rootless)
    assert go(box, call(), verified(signed)).status == "done"
    assert len(box.sleeps) == 1


@needs_opa
def test_recon_lookups_run_on_a_rootful_daemon(signed, box, monkeypatch):
    # A pin, which passed before the fix as after it: Docker Desktop is rootful and runs the osint lane
    # (06-build-review), so the rootless rule never reaches recon, and a lookup never asks the shell's daemon about
    # its runtime through doctor.
    monkeypatch.setattr(doctor, "rootless", lambda *a, **k: pytest.fail("a recon lookup asked doctor about the runtime"))
    box.outputs = [crtsh_reply()]
    assert go(box, call(), verified(signed)).status == "done"


# --- Every lookup records its start before its fetch ------------------------------
# Each test below failed before its fix.


@needs_opa
def test_every_lookup_records_its_start_before_the_fetch(signed, box, monkeypatch):
    # A lookup wrote nothing until its fetch ended, so a halt could not find a fetcher whose harness died with it
    # on the daemon it ran on.
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    seen = []
    fetch = box.container
    monkeypatch.setattr(osint.container, "_container", lambda cmd, name, timeout, **k: seen.append(audit.read("lab-001")[-1:]) or fetch(cmd, name, timeout, **k))
    assert go(box, call(), verified(signed)).status == "done"
    assert [e["kind"] for e in seen[0]] == ["call_started"]
    start = seen[0][0]
    # The start also names the call, the address its guard opens and its hard deadline.
    assert re.fullmatch(r"[0-9a-f]{32}", start["data"]["call_id"]) and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", start["data"]["deadline"])
    assert {k: v for k, v in start["data"].items() if k not in ("call_id", "deadline")} == {"run_id": "r1", "lane": "osint", "tool": "crtsh", "plan": None, "daemon": DAEMON, "address": PUBLIC}
    (q,) = entries(osint.QUERY)
    assert q.get("start_entry") == start["seq"]
    assert osint.records("lab-001")[0].get("start_entry") == start["seq"]
    assert audit.open_starts(audit.read("lab-001")) == []


# --- A fetch whose guard cannot be removed ------------------------------------
# Each test below failed before its fix.


@needs_opa
def test_a_fetch_whose_guard_cannot_be_removed_says_it_ran_and_keeps_its_start_open(signed, box, monkeypatch):
    # Every RunError read "the fetch was cut off", so a fetch that finished, whose only failure was its guard's rm -f,
    # was recorded as cut off; and its osint_query closed the start, so no later halt dialled that daemon for a guard
    # that may still stand open to the source's address. Failed before its change: the finished
    # fetch keeps its reply and its facts, and every query it recorded says the guard may stand.
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]

    def stuck(name, **_):
        raise osint.guard.GuardError(f"egress guard {name} may not have been removed: docker rm did not finish in 60 seconds")

    monkeypatch.setattr(osint.guard, "stop", stuck)
    result = go(box, call(), verified(signed))
    assert result.status == "done", result.reasons
    assert result.facts == 3 and result.failure_class is None
    (q,) = entries(osint.QUERY)
    assert q["sent"] is True and q["status"] == "done" and q["http_status"] == 200 and q.get("unstopped") is True
    assert re.fullmatch(r"egress guard knight-[0-9a-f]{32}-1-guard may not have been removed: docker rm did not finish in 60 seconds", q["cleanup"])
    assert "failure_class" not in q
    assert [e["seq"] for e in audit.open_starts(audit.read("lab-001"))] == [q["start_entry"]]


# --- A fetch stopped before it ran whose guard cannot be removed --------
# The test below failed with the osint stop's `unstopped` mark taken out.


@needs_opa
def test_a_fetch_stopped_once_its_guard_is_up_whose_guard_cannot_be_removed_keeps_its_start_open(signed, box, monkeypatch):
    # No test reached this path, so a stop that dropped the `unstopped` mark stayed green: the osint_query entry then
    # closed the start, and no later halt dialled the daemon for a guard that may still stand open to the source.
    box.outputs = [crtsh_reply()]

    def stuck(name, **_):
        raise osint.guard.GuardError(f"egress guard {name} may not have been removed: docker rm did not finish in 60 seconds")

    monkeypatch.setattr(osint.guard, "stop", stuck)
    result = go(box, call(), verified(signed), lane_stopped=lambda: LANE_STOP if box.guards else None)
    q = entries(osint.QUERY)[-1]
    assert result.status == "refused" and box.cmds == []
    assert q["lane_stopped"] is True and q["sent"] is False and q.get("unstopped") is True
    assert len(q["reasons"]) == 1 and re.fullmatch(rf"{re.escape(LANE_STOP)}; egress guard knight-[0-9a-f]{{32}}-1-guard may not have been removed: docker rm did not finish in 60 seconds", q["reasons"][0])
    assert [e["seq"] for e in audit.open_starts(audit.read("lab-001"))] == [q["start_entry"]]


# --- An osint call's id, lease and deadline, and reconcile in the osint lane ----------
# Each test below failed before its change.


def _label(cmd, key):
    """The value of the docker label `key` in one docker run command, or None when the command carries no such label."""
    found = [cmd[i + 1].split("=", 1)[1] for i, a in enumerate(cmd[:-1]) if a == "--label" and cmd[i + 1].startswith(f"{key}=")]
    return found[0] if found else None


@needs_opa
def test_osint_containers_carry_the_call_labels(signed, box, monkeypatch):
    # A fetcher and its guard had random names and no label named their call, so knight reconcile could tie neither
    # to the start that committed it, and the start recorded no call id, no address and no deadline. Now the call
    # id is in the fetcher's name and in the knight.call, knight.attempt and knight.deadline labels of both
    # containers, the start records the three, every query names the call, and no fetch outlives its hard deadline,
    # which never passes the window end.
    started = []
    real = osint.guard.start
    monkeypatch.setattr(osint.guard, "start", lambda *a, **k: started.append((a, k)) or real(*a, **k))
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    doc = verified(signed)
    assert go(box, call(), doc).status == "done"
    (cmd,) = box.cmds
    name = re.fullmatch(r"knight-([0-9a-f]{32})-1", cmd[cmd.index("--name") + 1])
    assert name, cmd
    call_id = name.group(1)
    (start,) = [e for e in audit.read("lab-001") if e["kind"] == audit.CALL_STARTED]
    data = start["data"]
    assert (data["call_id"], data["address"]) == (call_id, PUBLIC)
    deadline = datetime.strptime(data["deadline"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    assert datetime.strptime(start["time"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC) < deadline <= credential.window_end(doc)
    assert (_label(cmd, "knight.call"), _label(cmd, "knight.attempt"), _label(cmd, "knight.deadline")) == (call_id, "1", data["deadline"])
    ((args, kwargs),) = started
    assert args[2] == f"knight-{call_id}-1-guard"
    assert (kwargs["call_id"], kwargs["attempt"], kwargs["deadline"]) == (call_id, 1, deadline)
    assert deadline < kwargs["until"] <= credential.window_end(doc)
    assert [q.get("call_id") for q in entries(osint.QUERY)] == [call_id]


@needs_opa
def test_an_osint_call_holds_its_lease_while_it_runs(signed, box, monkeypatch):
    # An osint call took no lease, so knight reconcile could not tell a fetch still running from one whose process
    # died. Now osint.execute holds the call's lease from its first step until it returns, as run.execute does.
    seen = []
    fetch = box.container

    def held(cmd, name, timeout, **k):
        found = re.fullmatch(r"knight-([0-9a-f]{32})-1", name)
        if found is None:
            seen.append(f"no call id in {name}")
        else:
            with reconcile.try_lease("lab-001", found.group(1)) as free:
                seen.append(free)
        return fetch(cmd, name, timeout, **k)

    monkeypatch.setattr(osint.container, "_container", held)
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    assert go(box, call(), verified(signed)).status == "done"
    assert seen == [False]
    leases = records.home() / "leases" / "lab-001"
    assert not leases.exists() or list(leases.iterdir()) == []


@needs_opa
def test_a_lookup_takes_the_call_id_it_is_given(signed, box, monkeypatch):
    # knightd hands each lookup the id its queue row holds, so its start, its lease, its fetcher and every
    # query it records name that id; an id that is not 32 lowercase hex digits is refused before any entry or lease.
    given = "fedcba9876543210" * 2
    leased = []
    real_lease = osint.reconcile.lease
    monkeypatch.setattr(osint.reconcile, "lease", lambda engagement, call_id: leased.append(call_id) or real_lease(engagement, call_id))
    for bad in ("F" * 32, "f" * 31, "f" * 32 + "\n", 5):
        with pytest.raises(osint.OsintError, match="call_id"):
            osint.execute(call(), verified(signed), call_id=bad)
    assert leased == [] and box.cmds == []
    assert not audit.chain_path("lab-001").exists()
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    assert osint.execute(call(), verified(signed), resolver=lambda host: PUBLIC, sleep=box.sleeps.append, call_id=given).status == "done"
    (cmd,) = box.cmds
    assert cmd[cmd.index("--name") + 1] == f"knight-{given}-1"
    (start,) = [e for e in audit.read("lab-001") if e["kind"] == audit.CALL_STARTED]
    assert start["data"]["call_id"] == given
    assert [q.get("call_id") for q in entries(osint.QUERY)] == [given]
    assert leased == [given]


@needs_opa
def test_a_lease_file_a_hard_kill_left_does_not_refuse_the_next_attempt_at_the_lookup(signed, box, monkeypatch):
    # Failed before its fix: as for a call (tests/test_run.py), a worker killed after it took a lookup's
    # lease and before the lookup's start leaves the lease file with no lock on it, and the next attempt under the same
    # call id raised FileExistsError out of osint.execute. The lookup takes its lease through reconcile.lease, the one
    # function run.execute uses, so it takes the file over the same way and holds it while it fetches.
    given = "0123456789abcdef" * 2
    left = reconcile.lease_path("lab-001", given)
    paths.private_dir(left.parent)
    left.write_bytes(b"")
    left.chmod(0o600)
    seen = []
    fetch = box.container

    def held(cmd, name, timeout, **k):
        with reconcile.try_lease("lab-001", given) as free:
            seen.append((name, free))
        return fetch(cmd, name, timeout, **k)

    monkeypatch.setattr(osint.container, "_container", held)
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    done = osint.execute(call(), verified(signed), resolver=lambda host: PUBLIC, sleep=box.sleeps.append, call_id=given)
    assert done.status == "done", done.reasons
    assert seen == [(f"knight-{given}-1", False)]
    (start,) = [e for e in audit.read("lab-001") if e["kind"] == audit.CALL_STARTED]
    assert start["data"]["call_id"] == given
    assert [q.get("call_id") for q in entries(osint.QUERY)] == [given]
    assert not left.exists()


# The fake daemon's identity, as an osint start on it records it (tests/fakebackend.py).
FAKE_DAEMON = {"name": "test", "host": "unix:///knight-test/docker.sock", "id": "test-daemon"}


def _osint_start(call_id):
    """A start as osint.execute writes it, on the fake daemon."""
    deadline = (datetime.now(UTC) + timedelta(minutes=6)).strftime("%Y-%m-%dT%H:%M:%SZ")
    data = {"call_id": call_id, "run_id": "r1", "lane": "osint", "tool": "crtsh", "plan": None, "daemon": dict(FAKE_DAEMON), "address": PUBLIC, "deadline": deadline}
    return audit.append("lab-001", audit.CALL_STARTED, data)


def _asked(start, **data):
    """A query the fetch of `start` recorded, as osint.execute records one."""
    c = {**call(), "destination": "crt.sh", "destination_address": PUBLIC, "daemon": dict(FAKE_DAEMON), "start_entry": start["seq"]}
    return osint._query(c, call_id=start["data"]["call_id"], **data)


def test_an_osint_start_with_no_query_is_abandoned_and_one_with_queries_is_not(monkeypatch):
    # An osint call's outcome is one query or several naming its start (a mail posture lookup writes six), never one
    # `call` entry, and reconcile read only `call` entries: it would have written a `call` entry, abandoned, for a
    # start whose fetch had recorded its queries. Now reconcile abandons an osint start only when no query names it,
    # with an `osint_query` entry of status `abandoned` (osint.abandon). A start whose queries say its guard may still
    # stand is not abandoned; once its daemon confirms none of its containers is left, a slot_release closes it.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend())
    silent, asked = _osint_start(secrets.token_hex(16)), _osint_start(secrets.token_hex(16))
    for question in ("MX example.com", "TXT example.com"):
        _asked(asked, question=question, sent=True, status="done", http_status=200, unstopped=True, cleanup="egress guard may not have been removed")
    for start in (silent, asked):
        fake.place("lab-001", "osint", call_id=start["data"]["call_id"])
    report = reconcile.reconcile("lab-001")
    assert report["left"] == [], report
    chain = audit.read("lab-001")
    assert [e for e in chain if e["kind"] == "call"] == []
    (abandoned,) = [e["data"] for e in chain if e["kind"] == osint.QUERY and e["data"]["status"] == reconcile.ABANDONED]
    assert abandoned["start_entry"] == silent["seq"] and abandoned["call_id"] == silent["data"]["call_id"]
    assert abandoned["failure_class"] == failure.UNKNOWN_OUTCOME and "unstopped" not in abandoned
    assert (abandoned["run_id"], abandoned["source"], abandoned["daemon"], abandoned["destination_address"]) == ("r1", "crtsh", FAKE_DAEMON, PUBLIC)
    (released,) = [e["data"] for e in chain if e["kind"] == audit.SLOT_RELEASE]
    assert (released["start_entry"], released["how"]) == (asked["seq"], reconcile.KILL_CONFIRMED)
    assert audit.open_starts(chain) == []
    assert [e[1] for e in fake.events if e[0] == "kill_call"] == [silent["data"]["call_id"], asked["data"]["call_id"]]
    assert reconcile.reconcile("lab-001")["entries"] == []


def test_an_osint_start_whose_kill_is_not_confirmed_is_abandoned_unstopped(monkeypatch):
    # As for a `call`: a daemon that does not answer leaves the abandoned query marked unstopped,
    # so the start stays open and the next halt dials that daemon.
    fakebackend.install(monkeypatch, fakebackend.FakeBackend(down="the socket is gone"))
    start = _osint_start(secrets.token_hex(16))
    report = reconcile.reconcile("lab-001")
    assert report["left"], report
    (abandoned,) = entries(osint.QUERY)
    assert abandoned["status"] == reconcile.ABANDONED and abandoned["unstopped"] is True and abandoned["start_entry"] == start["seq"]
    assert "the socket is gone" in abandoned["reasons"][0]
    assert [e["seq"] for e in audit.open_starts(audit.read("lab-001"))] == [start["seq"]]


def test_a_start_an_abandoned_query_names_takes_no_further_query():
    # Nothing stopped a query naming a start that reconcile had already abandoned, so a fetch that outlived its own
    # lease could add outcomes to a call already settled. Now such a query is refused and the chain left as it was;
    # a query naming another start still lands.
    gone, live = _osint_start(secrets.token_hex(16)), _osint_start(secrets.token_hex(16))
    _asked(gone, status=reconcile.ABANDONED, reasons=["the process that ran this call ended"], failure_class=failure.UNKNOWN_OUTCOME)
    before = audit.read("lab-001")
    with pytest.raises(audit.AuditError, match=rf"the osint call started at entry {gone['seq']} was abandoned at entry {before[-1]['seq']}"):
        _asked(gone, question="certificates for %.example.com", sent=True, status="done", http_status=200)
    assert audit.read("lab-001") == before
    assert _asked(live, question="certificates for %.example.com", sent=True, status="done", http_status=200)["data"]["start_entry"] == live["seq"]



# --- wait_needed reads only the last sent query to this source --------------------------------------
# Each test below kills a change to wait_needed that every lookup test let through: counting from the oldest query,
# which a fixed clock hides by giving every entry one time, and counting another source's query or one never sent,
# which no lookup test put ahead of a wait.

def query_entry(at, source="crtsh", sent=True):
    return {"kind": osint.QUERY, "time": at.strftime("%Y-%m-%dT%H:%M:%S.%fZ"), "data": {"source": source, "sent": sent}}


def test_the_wait_counts_from_the_latest_query_to_the_source_not_the_oldest():
    entries = [query_entry(AT - timedelta(seconds=10)), query_entry(AT - timedelta(seconds=2))]
    assert osint.wait_needed(entries, "crtsh", 12.0, AT) == 10.0


def test_a_query_to_another_source_does_not_count_toward_this_sources_wait():
    entries = [query_entry(AT - timedelta(seconds=10)), query_entry(AT - timedelta(seconds=1), source="rdap")]
    assert osint.wait_needed(entries, "crtsh", 12.0, AT) == 2.0


def test_a_query_that_was_never_sent_does_not_count_toward_the_wait():
    entries = [query_entry(AT - timedelta(seconds=10)), query_entry(AT - timedelta(seconds=1), sent=False)]
    assert osint.wait_needed(entries, "crtsh", 12.0, AT) == 2.0


@needs_opa
def test_a_lookup_records_the_tool_set_before_its_start(signed, box):
    # GA-305a: a lookup records the engagement's tool set, as a call does, before its start; a second lookup at the
    # same lock records none.
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))] * 2
    assert go(box, call(), verified(signed)).status == "done"
    kinds = [e["kind"] for e in audit.read("lab-001")]
    assert kinds.count(supply.TOOL_SET) == 1 and kinds.index(supply.TOOL_SET) < kinds.index(audit.CALL_STARTED), kinds
    (data,) = entries(supply.TOOL_SET)
    assert data["lock_sha256"] == supply.screen().lock_sha256 and data["tools_chain"] is None
    assert "example.com" not in json.dumps(data) and PUBLIC not in json.dumps(data)
    assert go(box, call(run_id="r2"), verified(signed)).status == "done"
    assert [e["kind"] for e in audit.read("lab-001")].count(supply.TOOL_SET) == 1


@needs_opa
def test_a_lookup_goes_on_when_the_tools_in_force_cannot_be_named(signed, box):
    # A lookup runs only Knight's own images, so a tools chain that does not verify leaves it to go
    # on with no tool_set entry.
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    paths.replace_private(paths.private_dir(supply.tools_chain().parent) / supply.TOOLS_CHAIN, b"not a chain\n")
    with pytest.raises(supply.ToolSetError):
        supply.tool_set()
    result = go(box, call(), verified(signed))
    assert result.status == "done", result.reasons
    assert entries(supply.TOOL_SET) == []


# --- the caller's hold, asked by the lookup up to its start entry ----------------------
# knightd's pump passes its hold to the lane (dispatch.execute_many), so a pause it sees while a lookup prepares hands
# the lookup back with nothing written for it. Each test below says stop at one of the lane's asks, and failed with that
# ask taken out (a mutant in a copy): the lookup went on to resolve, to the writer card or to its start, or wrote its
# refusal.


class Hold:
    """The caller's hold as the lane asks it: True (held) once `arm` was called."""

    def __init__(self, armed: bool = False) -> None:
        self.armed, self.asked = armed, 0

    def arm(self, *_: object) -> None:
        self.armed = True

    def __call__(self) -> bool:
        self.asked += self.armed
        return self.armed


def _lookup_handed_back(result, box) -> None:
    assert result.held_back and (result.status, result.reasons) == ("refused", [run.HELD_BEFORE_COMMIT]), result.reasons
    assert result.failure_class == failure.OPERATOR and box.guards == []
    written = [e["kind"] for e in audit.read("lab-001")] if audit.chain_path("lab-001").exists() else []
    assert osint.QUERY not in written and audit.CALL_STARTED not in written, written


def test_a_hold_already_said_hands_the_lookup_back_before_its_destination_resolves(signed, box, monkeypatch):
    allow_every_call(monkeypatch)
    _lookup_handed_back(go(box, call(), verified(signed), held=Hold(armed=True)), box)
    assert "resolved" not in box.__dict__


def test_a_hold_that_lands_while_the_images_are_made_ready_hands_the_lookup_back_before_the_writer_card(signed, box, monkeypatch):
    allow_every_call(monkeypatch)
    hold, ensured = Hold(), []
    made = images.ensure
    monkeypatch.setattr(images, "ensure", lambda name, root=None, **k: [made(name, root, **k), hold.arm()][0])
    monkeypatch.setattr(osint.keystore, "ensure", lambda engagement, **k: ensured.append(engagement))
    _lookup_handed_back(go(box, call(), verified(signed), held=hold), box)
    assert box.resolved == ["crt.sh"] and ensured == [] and hold.asked == 1


def test_a_hold_that_lands_while_the_lookup_waits_for_its_rate_hands_it_back_before_its_start(signed, box, monkeypatch):
    allow_every_call(monkeypatch)
    hold = Hold()
    needed = osint.wait_needed
    monkeypatch.setattr(osint, "wait_needed", lambda *a: [needed(*a), hold.arm()][0])
    _lookup_handed_back(go(box, call(), verified(signed), held=hold), box)
    assert hold.asked == 1


def test_a_hold_that_lands_during_the_rate_wait_itself_hands_the_lookup_back(signed, box, monkeypatch):
    # The lookup's last ask comes after the rate wait's sleep, so a hold that lands while it
    # sleeps hands the lookup back.
    allow_every_call(monkeypatch)
    hold = Hold()
    monkeypatch.setattr(osint, "wait_needed", lambda *a: 1.0)

    class Sleeps(list):
        def append(self, seconds):
            super().append(seconds)
            hold.arm()

    box.sleeps = Sleeps()
    _lookup_handed_back(go(box, call(), verified(signed), held=hold), box)
    assert box.sleeps == [1.0] and hold.asked == 1


def test_an_rdap_redirect_asks_the_callers_hold_again(signed, box, monkeypatch):
    # The hop after a redirect is a fetch of its own, after a rate wait of its own, so it asks the
    # caller's hold again before its start. The first fetch already wrote its start and its query, so a held hop is a
    # recorded refusal and the lookup finishes; it never goes back to queued.
    allow_every_call(monkeypatch)
    box.outputs = [
        envelope("ip 198.51.100.0/24", b"", status=302, location="https://rdap.db.ripe.net/ip/198.51.100.0/24"),
        envelope("ip 198.51.100.0/24", fixture("rdap_ip_example.json")),
    ]
    result = go(box, call(tool="rdap", kind="ip_range", subject="198.51.100.0/24"), verified(signed), held=lambda: bool(box.cmds))
    assert len(box.cmds) == 1, "the redirect hop's fetch started after the caller's hold said stop"
    assert not result.held_back, "the first fetch ran, so the row must not go back to queued"
    assert result.status == "refused" and result.reasons == [run.HELD_BEFORE_COMMIT], (result.status, result.reasons)
    assert result.failure_class == failure.OPERATOR
    entries = audit.read("lab-001")
    started = [e for e in entries if e["kind"] == audit.CALL_STARTED]
    queries = [e for e in entries if e["kind"] == osint.QUERY]
    assert len(started) == 1, "the held hop wrote a start of its own"
    assert queries and queries[-1]["data"]["sent"] is False, queries[-1:]
    assert run.HELD_BEFORE_COMMIT in json.dumps(queries[-1]["data"]), queries[-1]


def test_a_hold_that_lands_while_the_start_waits_for_the_chain_lock_hands_the_lookup_back(signed, box, monkeypatch):
    # Failed before its change: the lookup's last ask came after the rate wait and before its start
    # entry waited for the chain's lock, so a pause that landed while another writer held the lock let the fetch start.
    # The ask under the lock hands the lookup back with no call_started entry, and nothing is fetched.
    from test_run import ContendedChain

    allow_every_call(monkeypatch)
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    contended, results = ContendedChain("lab-001", monkeypatch), []
    needed = osint.wait_needed
    monkeypatch.setattr(osint, "wait_needed", lambda *a: [needed(*a), contended.reached()][0])
    contended.run(lambda: results.append(go(box, call(), verified(signed), held=contended.held)))
    (result,) = results
    _lookup_handed_back(result, box)
    assert box.cmds == []
    # The answer that handed the lookup back was asked under the chain lock, through
    # run.ask_under_lock.
    assert contended.answers == [True]


# --- The stages of a lookup and the waits it has in flight are named ------------------
# Each test below failed before its fix: osint.execute named no stage and no wait, so a lookup bound to knightd's worker
# thread showed nothing in knight status.
INFLIGHT_CALL = "0123456789abcdef" * 2


@needs_opa
def test_a_lookups_stages_and_waits_are_named_in_order_for_a_bound_thread_and_gone_after(signed, box, monkeypatch):
    # Both gate asks qualify the lookup, the address lookup between them names nothing, the images are its prepare
    # stage, the start entry waits on the chain's lock in its commit stage, the fetcher's docker run is its start
    # (container.py) and the record of its replies its collect stage.
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    writes = inflight_writes(monkeypatch)
    observe.bind(INFLIGHT_CALL, "lab-001")
    try:
        result = go(box, call(), verified(signed))
        assert observe.read() == observe.Found([], 0)
    finally:
        observe.unbind()
    assert result.status == "done", result.reasons
    assert writes == [
        ("qualify", None), ("qualify", "opa eval"), ("qualify", None),
        ("qualify", None), ("qualify", "opa eval"), ("qualify", None),
        ("prepare", None),
        ("commit", None), ("commit", "chain lock wait"), ("commit", None),
        ("start", None), ("start", "docker run"), ("start", None),
        ("collect", None),
    ]


@needs_opa
def test_an_unbound_lookup_writes_no_file(signed, box, monkeypatch):
    box.outputs = [envelope("certificates for %.example.com", fixture("crtsh_example.json"))]
    writes = inflight_writes(monkeypatch)
    result = go(box, call(), verified(signed))
    assert result.status == "done", result.reasons
    assert writes == [] and not (paths.home() / "run" / "inflight").exists()


# --- GA-297: censys host lookups through the call's broker ------------------------------------

CENSYS_SOURCES = ["crtsh", "rdap", "mail_posture", "censys"]

# A censys API key for the tests below: printable ASCII of the length records.check_key takes, and a word no other
# byte Knight writes holds, so finding it anywhere but the broker's standard input is a leak.
KEY_CANARY = b"KNIGHTOSINTCANARY*7c1e/b93d=40aa"
CENSYS_REPLY = "host 198.51.100.7"


class Brokers:
    """broker.start as container.Docker calls it, stubbed, and what each broker it started was handed.

    It keeps the spec, the key's bytes as they were handed (the stand-in for the broker's standard input) and the
    image, zeroes the credential as the real start does, raises BrokerError with `fails` when set, its `left` set to
    `left` (why a broker whose kill was not confirmed may still run), and returns a handle whose close gives `report`.
    `on_start`, when set, is called as the launch arrives.
    """

    def __init__(self):
        self.handed = []
        self.report = kbroker.Report(requests=1, refused={}, complete=True, unstopped=False)
        self.fails = None
        self.left = None
        self.on_start = None

    def start(self, spec, credential, *, daemon, name, image, guard_name, **_):
        if self.on_start is not None:
            self.on_start()
        self.handed.append((spec, bytes(credential.key), image))
        credential.zero()
        if self.fails is not None:
            exc = kbroker.BrokerError(self.fails)
            exc.left = self.left
            raise exc
        report = self.report

        class Handle:
            def close(self, seconds=kbroker.CLOSE_SECONDS):
                return report

        return Handle()


@pytest.fixture
def brokers(box, monkeypatch):
    stub = Brokers()
    monkeypatch.setattr(kbroker, "start", stub.start)
    return stub


def censys_lookup(box, doc, **stops):
    box.outputs = [envelope(CENSYS_REPLY, fixture("censys_host_example.json"))]
    return go(box, call("censys", "ip_range", "198.51.100.7"), doc, **stops)


def no_source_lock(tool, src=None):
    pytest.fail(f"the lookup took the {tool} source lock")


def test_the_censys_profile_runs_through_the_broker_and_declares_no_output():
    from knight import broker

    prof = profile.load("osint", "censys")
    # No `output`: the fetcher writes its JSON lines to stdout as every source's does; the in-image wrapper is
    # nmap's and naabu's alone.
    assert "output" not in prof.data
    assert prof.broker == {
        "host": "api.platform.censys.io", "method": "GET", "paths": ["/v3/global/asset/host/{subject}"],
        "credential": {"header": "Authorization", "scheme": "Bearer"}, "accept": "application/vnd.censys.api.v3.host.v1+json",
        "max_requests": 1, "subject": "address",
        # Censys Free's 100 credits a month as 100 requests per 30 days, until the operator lowers it.
        "budget": {"requests": 100, "per_days": 30},
    }
    # The broker's host is the source's one catalog endpoint, and the fetcher is handed the broker's address alone.
    assert osint.source("censys")["endpoints"] == [prof.broker["host"]]
    argv = prof.argv({}, {"broker.url": profile.BROKER_URL, "subject": "198.51.100.7", "subject_kind": "ip_range", "osint.interval_seconds": "10"})
    assert argv == ["censys", *CENSYS_ARGS]
    # One broker address, written in three places that cannot import each other (pipeline row 22).
    assert fetcher().BROKER == broker.URL == profile.BROKER_URL
    assert prof.data["parser"] == osint.parser_name("censys") == "censys_host_v1"
    # The path the fetcher asks is the one path the call's broker forwards, with the Accept value the fetcher sends.
    spec = broker.spec_for(prof, {"tool": "censys", "subject": "198.51.100.7", "destination_address": PUBLIC}, "0123456789abcdef", until=datetime.now(UTC) + timedelta(minutes=5), interval=10.0)
    asked = fetcher().questions("censys", "/", "ip_range", "198.51.100.7", [])
    assert spec.paths == tuple(q["path"] for q in asked) and {q["accept"] for q in asked} == {spec.accept}


def test_censys_refuses_a_range_subject(signed, box):
    # Censys answers about one address and the broker's path takes one, so a range, or one address written with a
    # prefix length, is refused before the gate with fixed text, with nothing resolved or started. The source cannot
    # answer for a subject the scope may list, so the refusal is class infra_fatal and a run credential never counts it
    # (it was class policy, and counted).
    for n, subject in enumerate(("198.51.100.0/24", "198.51.100.7/32"), 1):
        result = go(box, call("censys", "ip_range", subject), verified(signed, sources=CENSYS_SOURCES))
        assert result.status == "refused" and result.failure_class == failure.INFRA_FATAL
        assert result.reasons == [osint.ONE_ADDRESS] and subject not in osint.ONE_ADDRESS
        q = entries(osint.QUERY)
        assert len(q) == n and q[-1]["status"] == "refused" and q[-1]["sent"] is False
        assert q[-1]["failure_class"] == failure.INFRA_FATAL and not failure.counted(q[-1])
    assert box.cmds == [] and box.guards == [] and "resolved" not in box.__dict__


@needs_opa
def test_a_censys_422_is_the_operators_setup_and_never_target_caused(signed, box, brokers):
    # Censys's reference lists 422 Missing Organization ID and does not say when it fires: a paid account's key with
    # no organization id is the likeliest cause, which is the operator's setup, so the lookup fails class operator,
    # which a run credential never counts, and the source is not stopped for the run.
    doc = verified(signed, sources=CENSYS_SOURCES)
    # A censys lookup runs only with the engagement's key, through the call's broker (stubbed here).
    osint.add_key("lab-001", "censys", KEY_CANARY, doc)
    box.outputs = [envelope("host 198.51.100.7", b'{"error": "Missing Organization ID"}', status=422)]
    result = go(box, call("censys", "ip_range", "198.51.100.7"), doc)
    assert result.status == "failed" and result.failure_class == failure.OPERATOR
    assert result.reasons == [osint.SETUP_STATUSES["censys"][422]] and "422 Missing Organization ID" in result.reasons[0]
    assert result.stopped is None and entries(osint.STOPPED) == []
    q = entries(osint.QUERY)[-1]
    assert q["sent"] is True and q["http_status"] == 422 and q["status"] == "failed" and q["failure_class"] == failure.OPERATOR
    assert q["reasons"] == result.reasons and not failure.counted(q)
    # Any other status from Censys keeps the shape every source's failed reply has.
    box.outputs = [envelope("host 198.51.100.7", b"{}", status=404)]
    result = go(box, call("censys", "ip_range", "198.51.100.7"), doc)
    assert result.status == "failed" and result.failure_class is None and result.reasons == ["host 198.51.100.7: HTTP 404"]
    assert "failure_class" not in entries(osint.QUERY)[-1]


# --- GA-297: a brokered lookup opens its key after its start and hands it to the call's broker alone -------------

# A docker command line for the end-to-end test below: it answers the broker's `docker run -i` as the broker does,
# keeping what came on its standard input, and logs every command it was given with its environment. guard.start and
# guard.stop are the box fixture's stubs, and the fetcher's own run is recorded by the test.
FAKE_DOCKER = """#!{python}
import json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
args = sys.argv[1:]
while args and args[0] == "--host":
    args = args[2:]
with open(os.path.join(HERE, "log.jsonl"), "a") as f:
    f.write(json.dumps({{"argv": sys.argv, "env": dict(os.environ)}}) + "\\n")
def take(n):
    got = b""
    while len(got) < n:
        chunk = os.read(0, n - len(got))
        if not chunk:
            break
        got += chunk
    return got
def keep(data):
    with open(os.path.join(HERE, "broker_stdin.bin"), "ab") as f:
        f.write(data)
if args[:1] in (["kill"], ["ps"]):
    sys.exit(0)
if args[:1] != ["run"] or "knight.role=broker" not in args:
    sys.exit(125)
head = take(4)
keep(head + take(int.from_bytes(head, "big") if len(head) == 4 else 0))
os.write(1, b'{{"ready": true}}\\n')
while chunk := os.read(0, 65536):
    keep(chunk)
os.write(1, b'{{"request": 1}}\\n{{"done": true}}\\n')
"""


@needs_opa
def test_a_censys_lookup_runs_through_the_broker_and_the_key_reaches_only_the_brokers_stdin(signed, box, monkeypatch, tmp_path, capfd, caplog):
    # The real broker.start, on a docker command line that answers as the broker does: the key added through
    # `knight osint key add` is opened after the lookup's start and written to the broker's standard input, and to
    # nothing else Knight writes, logs, prints or hands a container.
    folder = tmp_path / "cli"
    folder.mkdir()
    script = folder / "docker"
    script.write_text(FAKE_DOCKER.format(python=sys.executable))
    script.chmod(0o755)
    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: str(script) if name == "docker" else REAL_WHICH(name, *a, **k))
    fetched = []

    def fetcher_run(cmd, name, timeout, **kw):
        fetched.append({"argv": cmd, "env": kw.get("env")})
        return subprocess.CompletedProcess(cmd, 0, envelope(CENSYS_REPLY, fixture("censys_host_example.json")), b"")

    monkeypatch.setattr(osint.container, "_container", fetcher_run)
    seen = []
    real_run = osint.container.Docker.run

    def run_seen(self, prof, argv, image, isolation, **kw):
        seen.append({"argv": list(argv), "isolation": repr(isolation)})
        outcome = real_run(self, prof, argv, image, isolation, **kw)
        seen[-1]["outcome"] = repr(outcome)
        return outcome

    monkeypatch.setattr(osint.container.Docker, "run", run_seen)
    # Every logging record at every level, from any logger, is kept for the check below.
    caplog.set_level(logging.NOTSET)
    doc = verified(signed, sources=CENSYS_SOURCES)
    key_id = osint.add_key("lab-001", "censys", KEY_CANARY, doc)
    result = go(box, call("censys", "ip_range", "198.51.100.7"), doc)
    assert result.status == "done", result.reasons
    assert result.facts >= 1 and result.record is not None
    # The fetcher is handed the broker's loopback address, filled from the broker module's constant, and no slot text.
    (ran,) = seen
    assert ran["argv"][ran["argv"].index("--broker") + 1] == kbroker.URL and not any("{" in word for word in ran["argv"])
    canary = KEY_CANARY.decode()
    # The broker's standard input took the key in its one frame; nothing else did.
    assert (folder / "broker_stdin.bin").read_bytes() == struct.pack(">I", len(KEY_CANARY)) + KEY_CANARY
    logged = [json.loads(line) for line in (folder / "log.jsonl").read_text().splitlines()]
    assert any("knight.role=broker" in e["argv"] for e in logged)
    for e in logged:
        assert canary not in json.dumps(e)
    assert fetched and canary not in json.dumps(fetched)
    assert canary not in json.dumps(box.guards) and canary not in json.dumps(seen)
    assert canary not in chain_text() and canary not in sealed.text(result.record)
    for path in Path(os.environ["KNIGHT_HOME"]).rglob("*"):
        if path.is_file() and not path.is_symlink():
            assert KEY_CANARY not in path.read_bytes(), path
    out, err = capfd.readouterr()
    assert canary not in out + err
    # No logging record holds the key, in its message, its arguments or its traceback. A record keeps the objects it
    # was handed, and a key buffer is zeroed once the broker has it, so caplog.text, formatted as each record arrived,
    # is what shows a key logged from its buffer; the records show one logged as a copy.
    for rec in caplog.records:
        assert canary not in rec.getMessage() and canary not in repr(rec.msg) and canary not in repr(rec.args), rec
        assert canary not in str(rec.exc_text or "") and canary not in repr(rec.exc_info), rec
    assert canary not in caplog.text
    (start,) = entries(audit.CALL_STARTED)
    assert start["key_id"] == key_id and [q["broker_requests"] for q in entries(osint.QUERY)] == [1]


@needs_opa
def test_the_record_holds_the_key_id_and_the_broker_counts_only(signed, box, brokers):
    doc = verified(signed, sources=CENSYS_SOURCES)
    key_id = osint.add_key("lab-001", "censys", KEY_CANARY, doc)
    brokers.report = kbroker.Report(requests=1, refused={"path": 2}, complete=True, unstopped=False)
    result = censys_lookup(box, doc)
    assert result.status == "done", result.reasons
    (start,) = entries(audit.CALL_STARTED)
    assert start["key_id"] == key_id
    queries = entries(osint.QUERY)
    assert queries and all(q["key_id"] == key_id and q["broker_requests"] == 1 and q["broker_refused"] == {"path": 2} for q in queries)
    # Of the broker the chain holds the key id and the counts alone: no spec, no path, no image, no key.
    assert {k for q in queries for k in q if k.startswith(("broker", "key"))} == {"key_id", "broker_requests", "broker_refused"}
    assert KEY_CANARY.decode() not in chain_text() + sealed.text(result.record)
    # The broker was handed the key, the call's own address and path, and the guard's until.
    ((spec, key, image),) = brokers.handed
    assert key == KEY_CANARY and image == "knight-broker:test"
    assert (spec.key_id, spec.address, spec.host, spec.paths) == (key_id, PUBLIC, "api.platform.censys.io", ("/v3/global/asset/host/198.51.100.7",))
    hard = datetime.strptime(start["deadline"], commit.DEADLINE_FORMAT).replace(tzinfo=UTC)
    assert spec.until == int(commit.guard_until(hard, credential.window_end(doc)).timestamp())
    # The broker keeps the source's catalog interval between the requests it forwards, as the fetcher does.
    assert spec.interval == osint.interval_seconds(osint.source("censys")) == 10.0


@needs_opa
def test_a_brokered_lookup_with_no_key_is_refused_operator_before_the_source_lock(signed, box, brokers, monkeypatch):
    # A censys lookup in an engagement that keeps no censys key is the operator's setup: refused class operator, which
    # no run credential counts, before the source's lock and the rate wait, with nothing started and nothing sent.
    monkeypatch.setattr(osint, "source_lock", no_source_lock)
    result = censys_lookup(box, verified(signed, sources=CENSYS_SOURCES))
    assert result.status == "refused" and result.failure_class == failure.OPERATOR
    assert "add one with knight osint key add" in result.reasons[0]
    (q,) = entries(osint.QUERY)
    assert q["reason_code"] == osint.TOOL_KEY_MISSING == "tool_key_missing" and q["sent"] is False and q["failure_class"] == failure.OPERATOR
    assert not failure.counted(q) and "key_id" not in q
    assert entries(audit.CALL_STARTED) == [] and box.guards == [] and box.cmds == [] and brokers.handed == []


@needs_opa
def test_the_key_is_opened_only_after_the_start_entry(signed, box, brokers, monkeypatch):
    doc = verified(signed, sources=CENSYS_SOURCES)
    key_id = osint.add_key("lab-001", "censys", KEY_CANARY, doc)
    real_open = records.open_tool_key
    opened = []

    def started_with_key():
        return [s for s in entries(audit.CALL_STARTED) if s.get("key_id") == key_id]

    def open_after_start(engagement, source):
        assert started_with_key(), "the key was opened before the lookup's start entry"
        opened.append(source)
        return real_open(engagement, source)

    def launch_after_start():
        assert started_with_key(), "the broker's launch arrived before the lookup's start entry"

    monkeypatch.setattr(records, "open_tool_key", open_after_start)
    brokers.on_start = launch_after_start
    assert censys_lookup(box, doc).status == "done"
    assert opened == ["censys"] and len(brokers.handed) == 1


@needs_opa
def test_a_key_file_the_chain_does_not_name_is_refused(signed, box, brokers, monkeypatch):
    # The chain is the record of which key a source uses: a key file written behind its back (copied in, or written
    # with no `tool_key` entry) holds an id the chain does not name, and a chain whose key file is gone names one no
    # file holds. Either is refused as no key is, before the source's lock.
    doc = verified(signed, sources=CENSYS_SOURCES)
    named = osint.add_key("lab-001", "censys", KEY_CANARY, doc)
    other = records.write_tool_key("lab-001", "censys", b"KNIGHTOTHERKEY*0123456789abcdef")
    assert other != named and osint.stored_keys("lab-001") == {"censys": named}
    monkeypatch.setattr(osint, "source_lock", no_source_lock)
    for n in (1, 2):
        result = censys_lookup(box, doc)
        assert result.status == "refused" and result.failure_class == failure.OPERATOR
        assert "add one with knight osint key add" in result.reasons[0]
        q = entries(osint.QUERY)
        assert len(q) == n and q[-1]["reason_code"] == osint.TOOL_KEY_MISSING and q[-1]["sent"] is False and "key_id" not in q[-1]
        if n == 1:
            records.remove_tool_key("lab-001", "censys")
    assert entries(audit.CALL_STARTED) == [] and box.guards == [] and brokers.handed == []


@needs_opa
def test_a_key_that_does_not_open_is_refused_infra_fatal_after_its_start(signed, box, brokers):
    # The file's clear id matches the chain's, so the check before the lock passes; its sealed bytes were changed, so
    # it does not open. The start was written, so the refused query names it and closes it, with nothing sent.
    doc = verified(signed, sources=CENSYS_SOURCES)
    key_id = osint.add_key("lab-001", "censys", KEY_CANARY, doc)
    path = records.toolkeys_dir("lab-001") / "censys.key"
    raw = bytearray(path.read_bytes())
    raw[-1] ^= 1
    path.write_bytes(bytes(raw))
    result = censys_lookup(box, doc)
    assert result.status == "refused" and result.failure_class == failure.INFRA_FATAL
    (start,) = entries(audit.CALL_STARTED)
    (q,) = entries(osint.QUERY)
    assert q["start_entry"] == result.call["start_entry"] and q["sent"] is False and q["key_id"] == key_id and q["failure_class"] == failure.INFRA_FATAL
    assert start["key_id"] == key_id and audit.open_starts(audit.read("lab-001")) == []
    assert box.guards == [] and brokers.handed == []


@needs_opa
def test_a_broker_that_does_not_start_fails_the_lookup_with_nothing_sent(signed, box, brokers):
    doc = verified(signed, sources=CENSYS_SOURCES)
    key_id = osint.add_key("lab-001", "censys", KEY_CANARY, doc)
    brokers.fails = f"the broker for censys key {key_id} did not say it was ready within 20 seconds and was killed"
    result = censys_lookup(box, doc)
    assert result.status == "failed" and result.failure_class == failure.INFRA_TRANSIENT
    (q,) = entries(osint.QUERY)
    assert q["sent"] is False and q["key_id"] == key_id and brokers.fails in q["reasons"][0]
    assert "unstopped" not in q and audit.open_starts(audit.read("lab-001")) == []
    assert box.cmds == [] and len(brokers.handed) == 1


# --- A broker that never said ready ----------------------------------------
# Each test below failed before its change.


@needs_opa
def test_a_broker_whose_kill_was_not_confirmed_keeps_its_start_open(signed, box, brokers):
    # The broker never said ready and its kill was not confirmed, so it may still run holding the key: its query is
    # marked unstopped, so the start stays open for a halt or knight reconcile to find (audit.open_starts).
    doc = verified(signed, sources=CENSYS_SOURCES)
    key_id = osint.add_key("lab-001", "censys", KEY_CANARY, doc)
    brokers.left = "docker kill exited with 1, and docker ps still lists it"
    brokers.fails = f"the broker for censys key {key_id} did not say it was ready within 15 seconds and was killed; {brokers.left}"
    result = censys_lookup(box, doc)
    assert result.status == "failed" and result.failure_class == failure.INFRA_TRANSIENT
    (q,) = entries(osint.QUERY)
    assert q["sent"] is False and q.get("unstopped") is True and brokers.fails in q["reasons"][0]
    assert [e["seq"] for e in audit.open_starts(audit.read("lab-001"))] == [q["start_entry"]]
    assert box.cmds == [] and KEY_CANARY.decode() not in chain_text()


@needs_opa
@pytest.mark.parametrize("stop", ["halt", "lane"])
def test_a_broker_killed_by_a_halt_or_a_lane_stop_before_it_was_ready_reads_as_that_stop(signed, box, brokers, idle_daemons, stop):
    # A halt or a lane stop during the broker's ready wait kills the lane's containers, the broker's among them, so its
    # BrokerError follows the stop: container._unless_stopped asks for the stop and the lookup is filed as that stop and not
    # as the start's fault, with nothing sent. The kill switch reads halted, a lane stop refused.
    doc = verified(signed, sources=CENSYS_SOURCES)
    key_id = osint.add_key("lab-001", "censys", KEY_CANARY, doc)
    lane = []
    brokers.fails = f"the broker for censys key {key_id} ended before it was ready"
    brokers.on_start = (lambda: audit.halt("lab-001", "drill", "tester")) if stop == "halt" else (lambda: lane.append(True))
    result = censys_lookup(box, doc, lane_stopped=lambda: LANE_STOP if lane else None)
    cls = failure.POLICY if stop == "halt" else failure.DECOY
    status, said = ("halted", "engagement halted by kill switch before the fetch started") if stop == "halt" else ("refused", LANE_STOP)
    assert (result.status, result.failure_class) == (status, cls), result.reasons
    (q,) = entries(osint.QUERY)
    assert q["sent"] is False and q["status"] == status and q["failure_class"] == cls
    assert said in q["reasons"][0]
    assert "unstopped" not in q and audit.open_starts(audit.read("lab-001")) == []
    assert box.cmds == [] and len(brokers.handed) == 1


@needs_opa
@pytest.mark.parametrize("stop", ["halt", "lane"])
def test_a_broker_a_halt_or_a_lane_stop_ended_whose_kill_was_not_confirmed_keeps_its_start_open(signed, box, brokers, idle_daemons, monkeypatch, stop):
    # The halted branch's `unstopped` mark: a change that dropped it once passed every test.
    # A broker that ended before ready during a halt or a lane stop, whose kill its daemon did not confirm, may still
    # run holding the key: its query keeps the start open (audit.open_starts) and names the kill not confirmed. A halt
    # whose sweep reached the call's daemon closes the start itself, so this one's sweep reaches none, as a halt on a
    # daemon that did not answer would. The kill switch reads halted and a lane
    # stop refused, as with a kill the daemon confirmed. Failed before: the lane stop read halted.
    if stop == "halt":
        monkeypatch.setattr(audit, "sweep", lambda *args, **kwargs: [])
    doc = verified(signed, sources=CENSYS_SOURCES)
    key_id = osint.add_key("lab-001", "censys", KEY_CANARY, doc)
    lane = []
    brokers.left = "docker kill exited with 1, and docker ps still lists it"
    brokers.fails = f"the broker for censys key {key_id} ended before it was ready; {brokers.left}"
    brokers.on_start = (lambda: audit.halt("lab-001", "drill", "tester")) if stop == "halt" else (lambda: lane.append(True))
    result = censys_lookup(box, doc, lane_stopped=lambda: LANE_STOP if lane else None)
    cls = failure.POLICY if stop == "halt" else failure.DECOY
    status = "halted" if stop == "halt" else "refused"
    assert (result.status, result.failure_class) == (status, cls), result.reasons
    (q,) = entries(osint.QUERY)
    assert q["sent"] is False and q["status"] == status and q["failure_class"] == cls
    assert q.get("unstopped") is True and brokers.fails in q["reasons"][0]
    assert q.get("lane_stopped") is (True if stop == "lane" else None)
    assert q["reasons"][0].startswith(LANE_STOP if stop == "lane" else "the engagement was halted while the call's broker started")
    assert [e["seq"] for e in audit.open_starts(audit.read("lab-001"))] == [q["start_entry"]]
    assert box.cmds == [] and KEY_CANARY.decode() not in chain_text()


@needs_opa
def test_a_broker_host_off_the_sources_endpoints_is_refused_infra_fatal(signed, box, brokers, monkeypatch):
    # The broker connects to the address the gate passed for the destination, so its host must be that destination,
    # one of the source's catalog endpoints; a profile that names another is Knight's own fault.
    doc = verified(signed, sources=CENSYS_SOURCES)
    osint.add_key("lab-001", "censys", KEY_CANARY, doc)
    monkeypatch.setattr(profile.Profile, "broker", property(lambda self: {**self.data["broker"], "host": "search.censys.example"} if "broker" in self.data else None))
    monkeypatch.setattr(osint, "source_lock", no_source_lock)
    result = censys_lookup(box, doc)
    assert result.status == "refused" and result.failure_class == failure.INFRA_FATAL
    assert entries(audit.CALL_STARTED) == [] and box.guards == [] and brokers.handed == []


@needs_opa
def test_a_lost_broker_report_is_recorded_as_lost(signed, box, brokers):
    # A broker that never said done, or said what a broker never prints, leaves its counts unknown: the queries say
    # the report was lost and give no count, rather than a count Knight cannot vouch for.
    doc = verified(signed, sources=CENSYS_SOURCES)
    key_id = osint.add_key("lab-001", "censys", KEY_CANARY, doc)
    brokers.report = kbroker.Report(requests=0, refused={}, complete=False, unstopped=False, garbled=True)
    result = censys_lookup(box, doc)
    assert result.status == "done", result.reasons
    queries = entries(osint.QUERY)
    assert queries and all(q["key_id"] == key_id and q["broker_report"] == "lost" and q["broker_requests"] is None and q["broker_refused"] is None for q in queries)


@needs_opa
@pytest.mark.parametrize("complete", [True, False], ids=["report-read", "report-incomplete"])
@pytest.mark.parametrize("at_window_end", [False, True])
def test_a_brokered_fetch_cut_off_at_its_timeout_records_the_report_the_harness_read(signed, box, brokers, monkeypatch, at_window_end, complete):
    # The fetcher timed out after its broker forwarded the request: box.run closed the broker and read its report,
    # then raised the RunError the timeout caused, carrying that report (container.Docker.run sets `broker` on it).
    # The query was sent, names the key id and gives the broker's own counts; only a report that was not whole reads
    # as lost. The same holds for a fetch killed at the window end, which reads as halted.
    doc = verified(signed, sources=CENSYS_SOURCES)
    clock = {"now": seconds_before_the_window_end(doc, 90)} if at_window_end else {}
    # A key is used for at most 90 days after its tool_key entry, so the lookup at the window end runs with a key
    # added a day before its clock.
    ahead = (datetime.now(UTC) - clock["now"]()) / timedelta(days=1) + 1 if at_window_end else 0
    key_id = aged_key(monkeypatch, doc, ahead)
    brokers.report = kbroker.Report(requests=1, refused={"path": 1}, complete=complete, unstopped=False)

    def timed_out(cmd, name, timeout, **_):
        box.cmds.append(cmd)
        raise osint.container.RunError(f"tool did not finish in {timeout} seconds and was killed") from subprocess.TimeoutExpired(cmd, timeout)

    monkeypatch.setattr(osint.container, "_container", timed_out)
    result = go(box, call("censys", "ip_range", "198.51.100.7"), doc, **clock)
    assert (result.status, result.failure_class) == (("halted", failure.POLICY) if at_window_end else ("failed", failure.TOOL)), result.reasons
    (q,) = entries(osint.QUERY)
    assert q["sent"] is True and q["status"] == result.status and q["key_id"] == key_id
    if complete:
        assert (q["broker_requests"], q["broker_refused"]) == (1, {"path": 1})
        assert {k for k in q if k.startswith(("broker", "key"))} == {"key_id", "broker_requests", "broker_refused"}
    else:
        assert (q["broker_report"], q["broker_requests"], q["broker_refused"]) == ("lost", None, None)
        assert {k for k in q if k.startswith(("broker", "key"))} == {"key_id", "broker_report", "broker_requests", "broker_refused"}
    assert len(brokers.handed) == 1 and len(box.cmds) == 1 and KEY_CANARY.decode() not in chain_text()


@needs_opa
def test_a_brokered_fetch_whose_run_error_is_raised_before_the_broker_charges_no_key_budget(signed, box, brokers, monkeypatch):
    # A RunError box.run raises before its broker ever starts (broker_started False) ran no broker, so no request went
    # out: the query records broker_requests 0 and no lost report, and the key's budget is not charged.
    # Before the fix this read as lost with null counts, which charges the key its full budget for a broker that never
    # ran, burning one of a provider's 100 per 30 days on every such fault.
    doc = verified(signed, sources=CENSYS_SOURCES)
    key_id = osint.add_key("lab-001", "censys", KEY_CANARY, doc)

    def failed_with_no_report(*_, **__):
        raise osint.container.RunError("the tool's container could not be created")

    monkeypatch.setattr(type(osint.container.backend()), "run", failed_with_no_report)
    result = censys_lookup(box, doc)
    assert (result.status, result.failure_class) == ("failed", failure.INFRA_TRANSIENT), result.reasons
    (q,) = entries(osint.QUERY)
    assert q["key_id"] == key_id and q["broker_requests"] == 0 and q["broker_refused"] == {}
    assert "broker_report" not in q  # no report was lost: no broker ran to lose one
    assert KEY_CANARY.decode() not in chain_text()


@needs_opa
def test_a_brokered_lookup_whose_holder_faults_charges_no_key_budget(signed, box, brokers, monkeypatch):
    # The faithful path: the holder's own docker run fails (exit 125) before the broker starts, so the
    # real container run raises before handing the broker the key (broker_started False). The lookup fails, but the key
    # budget is not charged: broker_requests 0, no lost report, the broker never handed. Each fault would otherwise burn
    # one of the provider's 100 per 30 days, worse on a daemon where the holder always faults.
    doc = verified(signed, sources=CENSYS_SOURCES)
    key_id = osint.add_key("lab-001", "censys", KEY_CANARY, doc)
    real_popen = dockerinfo.popen

    def popen(cmd, **kwargs):
        if any(isinstance(w, str) and w.endswith("-holder") for w in cmd) and dockerargv.sub(list(cmd)) == "run":
            return dockerinfo.Process(list(cmd), b"", b"the holder image is not here\n", 125, False)
        return real_popen(cmd, **kwargs)

    monkeypatch.setattr(subprocess, "Popen", popen)
    result = censys_lookup(box, doc)
    assert (result.status, result.failure_class) == ("failed", failure.INFRA_TRANSIENT), result.reasons
    (q,) = entries(osint.QUERY)
    assert q["key_id"] == key_id and q["broker_requests"] == 0 and q["broker_refused"] == {}
    assert "broker_report" not in q and len(brokers.handed) == 0  # no broker was handed the key
    assert KEY_CANARY.decode() not in chain_text()


@needs_opa
def test_the_readied_holder_image_reaches_the_fetchers_holder_with_no_run_time_ensure(signed, box, brokers, monkeypatch):
    # osint._execute readies the holder image and hands it to the fetcher's Isolation; the holder uses
    # it as given and ensures none again at run time. Dropping the hand-off makes the holder fall back to a run-time
    # ensure, a second call here, so a sandbox/holder/ folder that changed after the readying would run unbound.
    doc = verified(signed, sources=CENSYS_SOURCES)
    osint.add_key("lab-001", "censys", KEY_CANARY, doc)
    holder_tag = "knight-holder:readied-b3"  # a distinct tag the ready hands off, so a wrong hand-off is told apart
    calls = []

    def counting(self, engagement=None, *, bound=None):
        calls.append(bound)
        return holder_tag

    monkeypatch.setattr(osint.container.Docker, "holder_image", counting)
    # The ready count alone does not say which image the holder ran, so a hand-off that
    # passes a wrong tag (not a dropped one) would survive. Spy on the holder's own `docker run` and pin the image in it.
    holder_runs = []
    prev_popen = subprocess.Popen

    def spy(cmd, **kwargs):
        c = [str(w) for w in cmd] if not isinstance(cmd, (str, bytes)) else [str(cmd)]
        if "run" in c and any(w.endswith("-holder") for w in c):
            holder_runs.append(c)
        return prev_popen(cmd, **kwargs)

    monkeypatch.setattr(subprocess, "Popen", spy)
    result = censys_lookup(box, doc)
    assert result.status == "done", result.reasons
    assert len(calls) == 1  # one ready; the holder used it, so no second, run-time ensure
    assert holder_runs, "the fetcher started a holder"
    assert all(holder_tag in argv for argv in holder_runs)  # the holder ran the readied image, not a wrong or ensured tag


@needs_opa
def test_a_broker_that_does_not_start_beside_a_guard_left_standing_is_recorded_unsent_and_unstopped(signed, box, brokers, monkeypatch):
    # The broker never said ready, so no fetcher started and nothing was sent, and the daemon did not confirm the
    # guard's removal: box.run raises the BrokerError with the guard named in it, and the query says sent false and
    # unstopped, so its start stays open for a halt or knight reconcile to find the guard.
    doc = verified(signed, sources=CENSYS_SOURCES)
    key_id = osint.add_key("lab-001", "censys", KEY_CANARY, doc)
    brokers.fails = f"the broker for censys key {key_id} did not say it was ready within 15 seconds and was killed"

    def stays(name, **_):
        box.guards.append(("stopped", name))
        raise osint.guard.GuardError(f"egress guard {name} may not have been removed: the daemon did not answer")

    monkeypatch.setattr(osint.guard, "stop", stays)
    result = censys_lookup(box, doc)
    assert result.status == "failed" and result.failure_class == failure.INFRA_TRANSIENT, result.reasons
    (q,) = entries(osint.QUERY)
    assert q["sent"] is False and q["unstopped"] is True and q["key_id"] == key_id and q["status"] == "failed"
    assert brokers.fails in q["reasons"][0] and "the daemon did not answer" in q["reasons"][0]
    assert not any(k.startswith("broker") for k in q)
    assert [s["seq"] for s in audit.open_starts(audit.read("lab-001"))] == [result.call["start_entry"]]
    assert box.cmds == [] and len(brokers.handed) == 1


@needs_opa
def test_a_censys_lookups_broker_start_and_close_are_named_in_its_start_stage(signed, box, brokers, monkeypatch):
    # The broker's start can take broker.READY_SECONDS and its close broker.CLOSE_SECONDS, so a bound brokered lookup
    # names both as its docker run in flight, in its start stage, as it names the fetcher's run between them.
    doc = verified(signed, sources=CENSYS_SOURCES)
    osint.add_key("lab-001", "censys", KEY_CANARY, doc)
    writes = inflight_writes(monkeypatch)
    observe.bind(INFLIGHT_CALL, "lab-001")
    try:
        result = censys_lookup(box, doc)
        assert observe.read() == observe.Found([], 0)
    finally:
        observe.unbind()
    assert result.status == "done", result.reasons
    run = [("start", None), ("start", "docker run"), ("start", None)]
    assert writes == [
        ("qualify", None), ("qualify", "opa eval"), ("qualify", None),
        ("qualify", None), ("qualify", "opa eval"), ("qualify", None),
        ("prepare", None),
        ("commit", None), ("commit", "chain lock wait"), ("commit", None),
        *run, *run, *run,
        ("collect", None),
    ]


def budgeted(monkeypatch, requests, per_days=30, cap=None):
    """The censys profile's broker map with the budget given, and its request cap when `cap` is set."""

    def broker(self):
        if "broker" not in self.data:
            return None
        mapping = {**self.data["broker"], "budget": {"requests": requests, "per_days": per_days}}
        return mapping if cap is None else {**mapping, "max_requests": cap}

    monkeypatch.setattr(profile.Profile, "broker", property(broker))


@needs_opa
def test_a_spent_key_budget_refuses_before_the_source_lock(signed, box, brokers, monkeypatch):
    # A key's budget across calls is read from the chain: the requests its brokers forwarded inside the budget's
    # window, counted once per call, plus this lookup's cap, must fit it. Past that the lookup is refused
    # key_budget_spent, class operator, which no run credential counts, before the source's lock and the rate wait,
    # with nothing started and nothing sent. The budget is the key id's: a new key starts with all of it.
    doc = verified(signed, sources=CENSYS_SOURCES)
    key_id = osint.add_key("lab-001", "censys", KEY_CANARY, doc)
    budgeted(monkeypatch, requests=2)
    for _ in range(2):
        assert censys_lookup(box, doc).status == "done"
    real_lock = osint.source_lock
    monkeypatch.setattr(osint, "source_lock", no_source_lock)
    result = censys_lookup(box, doc)
    assert result.status == "refused" and result.failure_class == failure.OPERATOR, result.reasons
    assert key_id in result.reasons[0] and "2 of the 2 requests" in result.reasons[0]
    q = entries(osint.QUERY)
    assert len(q) == 3 and q[-1]["reason_code"] == osint.KEY_BUDGET_SPENT == "key_budget_spent"
    assert q[-1]["sent"] is False and q[-1]["failure_class"] == failure.OPERATOR and q[-1]["key_id"] == key_id
    assert not failure.counted(q[-1]) and not any(k.startswith("broker") for k in q[-1])
    assert len(entries(audit.CALL_STARTED)) == 2 and len(brokers.handed) == 2 and len(box.cmds) == 2
    monkeypatch.setattr(osint, "source_lock", real_lock)
    other = osint.add_key("lab-001", "censys", b"KNIGHTOTHERKEY*0123456789abcdef", doc)
    assert censys_lookup(box, doc).status == "done"
    assert entries(audit.CALL_STARTED)[-1]["key_id"] == other != key_id


@needs_opa
def test_a_lost_report_counts_the_whole_cap(signed, box, brokers, monkeypatch):
    # A lookup whose broker report was lost may have forwarded every request its cap allows, so the budget counts
    # it at the cap: here 2 of a budget of 3, and the next lookup, which may forward 2 more, is refused.
    doc = verified(signed, sources=CENSYS_SOURCES)
    key_id = osint.add_key("lab-001", "censys", KEY_CANARY, doc)
    budgeted(monkeypatch, requests=3, cap=2)
    brokers.report = kbroker.Report(requests=0, refused={}, complete=False, unstopped=False, garbled=True)
    assert censys_lookup(box, doc).status == "done"
    assert [q["broker_report"] for q in entries(osint.QUERY)] == ["lost"]
    monkeypatch.setattr(osint, "source_lock", no_source_lock)
    result = censys_lookup(box, doc)
    assert result.status == "refused" and result.failure_class == failure.OPERATOR, result.reasons
    assert key_id in result.reasons[0] and "2 of the 3 requests" in result.reasons[0]
    assert entries(osint.QUERY)[-1]["reason_code"] == osint.KEY_BUDGET_SPENT and len(brokers.handed) == 1


@needs_opa
@pytest.mark.parametrize(("requests", "outcome"), [(1, "refused"), (2, "done")])
def test_a_lookup_of_the_same_key_that_spends_the_budget_first_is_counted_under_the_source_lock(signed, box, brokers, monkeypatch, requests, outcome):
    # Two lookups of one key can both pass the budget's first read, before the source's lock. Here a whole lookup of
    # the same key runs while the outer one waits for the lock, so the budget is read again under the lock from the
    # chain the rate wait reads: with a budget of 1 the outer lookup is refused key_budget_spent with nothing started,
    # and with a budget of 2 it runs and the inner call is counted once, so the key has spent 2.
    doc = verified(signed, sources=CENSYS_SOURCES)
    key_id = osint.add_key("lab-001", "censys", KEY_CANARY, doc)
    budgeted(monkeypatch, requests=requests)
    real_lock = osint.source_lock
    entered: list[str] = []
    inner: list[osint.Result] = []

    @contextlib.contextmanager
    def raced(tool, src=None):
        # On its first entry, a whole lookup of the same key runs, taking this lock (its second entry) for itself.
        entered.append(tool)
        if len(entered) == 1:
            inner.append(go(box, call("censys", "ip_range", "198.51.100.7"), doc))
        with real_lock(tool, src) as held:
            yield held

    monkeypatch.setattr(osint, "source_lock", raced)
    box.outputs = [envelope(CENSYS_REPLY, fixture("censys_host_example.json"))] * 2
    result = go(box, call("censys", "ip_range", "198.51.100.7"), doc)
    assert [r.status for r in inner] == ["done"] and entered == ["censys", "censys"]
    assert result.status == outcome, result.reasons
    starts = entries(audit.CALL_STARTED)
    assert len(starts) == len(brokers.handed) == len(box.cmds) == requests and {s["key_id"] for s in starts} == {key_id}
    if outcome == "refused":
        assert result.failure_class == failure.OPERATOR and key_id in result.reasons[0] and "1 of the 1 requests" in result.reasons[0]
        assert entries(osint.QUERY)[-1]["reason_code"] == osint.KEY_BUDGET_SPENT and entries(osint.QUERY)[-1]["sent"] is False
    # The refusal under the lock is logged as the first read's is; the first read passed both lookups, so it logged none.
    assert [r["data"] for r in logged("key_budget_spent")] == ([{"source": "censys", "key_id": key_id}] if outcome == "refused" else [])
    since = datetime.now(UTC) - timedelta(days=30)
    assert osint.key_budget_used(audit.read("lab-001"), key_id, 1, since) == (1 if outcome == "refused" else 2)


MISSING = object()


@needs_opa
@pytest.mark.parametrize(("forged", "outcome"), [(-100, "refused"), (1.5, "refused"), (True, "refused"), ("1", "refused"), (None, "refused"), (MISSING, "refused"), (0, "done")], ids=["negative", "fraction", "boolean", "text", "null", "missing", "zero"])
def test_a_forged_broker_count_counts_the_whole_cap(signed, box, brokers, monkeypatch, forged, outcome):
    # Only a whole number of 0 or more counts as the requests a call's broker forwarded. A query that says it was
    # sent and carries any other broker_requests, a negative or fractional number, a boolean, text, null with no lost
    # report, or none at all, counts the call's whole cap, so a near-spent budget is refused and never reopened.
    # The forged query is written through the lane's own query writer. The cap is 2, so a boolean read as the
    # number 1 would fit where the cap does not.
    doc = verified(signed, sources=CENSYS_SOURCES)
    key_id = osint.add_key("lab-001", "censys", KEY_CANARY, doc)
    budgeted(monkeypatch, requests=4, cap=2)
    assert censys_lookup(box, doc).status == "done"
    assert [q["broker_requests"] for q in entries(osint.QUERY)] == [1]
    counts = {} if forged is MISSING else {"broker_requests": forged}
    osint._query({**call("censys", "ip_range", "198.51.100.7"), "key_id": key_id}, call_id="forged", sent=True, status="done", broker_refused={}, **counts)
    monkeypatch.setattr(osint, "source_lock", no_source_lock if outcome == "refused" else osint.source_lock)
    result = censys_lookup(box, doc)
    assert result.status == outcome, result.reasons
    if outcome == "refused":
        assert result.failure_class == failure.OPERATOR and "3 of the 4 requests" in result.reasons[0]
        assert entries(osint.QUERY)[-1]["reason_code"] == osint.KEY_BUDGET_SPENT and len(brokers.handed) == 1


def test_a_keys_budget_counts_each_call_once_inside_its_window():
    # Every query of a brokered call carries the same counts, so a call is counted once. A call whose report was
    # lost, a start no query names yet (in flight, or its process died) and a start knight reconcile abandoned may
    # each have forwarded the whole cap. A call refused before its broker forwarded nothing. Queries and starts
    # older than the window, and another key's, are not counted; one exactly as old as the window is inside it.
    at = datetime(2026, 11, 6, 12, 0, 0, tzinfo=UTC)

    def stamp(days):
        return (at - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    def query(call_id, days, key="1111111111111111", **data):
        return {"kind": osint.QUERY, "time": stamp(days), "data": {"call_id": call_id, **({"key_id": key} if key else {}), **data}}

    def start(call_id, days, key="1111111111111111"):
        return {"kind": audit.CALL_STARTED, "time": stamp(days), "data": {"call_id": call_id, "key_id": key}}

    counted = {"broker_refused": {}}
    lost = {"broker_report": "lost", "broker_requests": None, "broker_refused": None}
    chain = [
        start("a", 1), query("a", 1, broker_requests=3, **counted), query("a", 1, broker_requests=3, **counted),
        start("b", 2), query("b", 2, **lost),
        start("c", 31), query("c", 31, broker_requests=5, **counted),
        start("d", 1, key="2222222222222222"), query("d", 1, key="2222222222222222", broker_requests=7, **counted),
        start("e", 1), query("e", 1, sent=False, status="refused"),
        query("f", 0, sent=False, status="refused", reason_code=osint.KEY_BUDGET_SPENT),
        start("g", 0),
        start("h", 3), query("h", 3, key=None, status=reconcile.ABANDONED, sent=None),
        start("i", 30), query("i", 30, broker_requests=2, **counted),
    ]
    assert osint.key_budget_used(chain, "1111111111111111", 4, at - timedelta(days=30)) == 3 + 4 + 4 + 4 + 2
    assert osint.key_budget_used(chain, "2222222222222222", 4, at - timedelta(days=30)) == 7
    assert osint.key_budget_used(chain, "1111111111111111", 4, at - timedelta(days=1, minutes=1)) == 3 + 4


def test_a_keys_budget_passes_by_an_entry_with_no_call_id_and_counts_a_time_it_cannot_read():
    # An entry whose data is no mapping, or whose call id is no string, names no call and counts nothing. A start of
    # the key whose time Knight cannot read counts as inside the window, so it takes the whole cap.
    since = datetime(2026, 10, 7, 12, 0, 0, tzinfo=UTC)
    key = "1111111111111111"
    chain = [
        {"kind": audit.CALL_STARTED, "time": "not a time", "data": {"call_id": "u", "key_id": key}},
        {"kind": osint.QUERY, "time": "2026-11-06T12:00:00.000000Z", "data": ["call_id", "u"]},
        {"kind": audit.CALL_STARTED, "time": "2026-11-06T12:00:00.000000Z", "data": {"call_id": 7, "key_id": key}},
        {"kind": osint.QUERY, "time": "2026-11-06T12:00:00.000000Z", "data": {"call_id": None, "key_id": key, "broker_requests": 9}},
    ]
    assert osint.key_budget_used(chain, key, 4, since) == 4
    assert osint.key_budget_used(chain[1:], key, 4, since) == 0


@needs_opa
def test_a_key_replaced_after_its_check_is_refused_infra_fatal_after_its_start_and_zeroed(signed, box, brokers, monkeypatch):
    # `knight osint key add` replaced the key file after the check before the source's lock passed: the key opened
    # after the start holds another id than the one the start names. The lookup is refused infra_fatal with nothing
    # sent, the opened key's bytes are zeroed, and no broker and no fetcher start.
    doc = verified(signed, sources=CENSYS_SOURCES)
    key_id = osint.add_key("lab-001", "censys", KEY_CANARY, doc)
    other = b"KNIGHTOTHERKEY*0123456789abcdef"
    real_open = records.open_tool_key
    opened = []

    def replaced_then_opened(engagement, source):
        # add_key opens the live key to refuse an identical one, so the real opener is put back before it runs.
        monkeypatch.setattr(records, "open_tool_key", real_open)
        opened.append(osint.add_key(engagement, source, other, doc))
        got = real_open(engagement, source)
        opened.append(got)
        return got

    monkeypatch.setattr(records, "open_tool_key", replaced_then_opened)
    result = censys_lookup(box, doc)
    new_id, (got_id, key) = opened
    assert got_id == new_id != key_id
    assert result.status == "refused" and result.failure_class == failure.INFRA_FATAL
    assert key == bytearray(len(other)), "the opened key was not zeroed"
    (start,) = entries(audit.CALL_STARTED)
    (q,) = entries(osint.QUERY)
    assert start["key_id"] == key_id and q["key_id"] == key_id and q["start_entry"] == result.call["start_entry"]
    assert q["sent"] is False and q["status"] == "refused" and q["failure_class"] == failure.INFRA_FATAL
    assert new_id in q["reasons"][0] and key_id in q["reasons"][0]
    assert audit.open_starts(audit.read("lab-001")) == []
    assert box.guards == [] and box.cmds == [] and brokers.handed == []
    assert other.decode() not in chain_text() and KEY_CANARY.decode() not in chain_text()


@needs_opa
def test_a_halt_during_a_brokered_fetch_reads_halted_and_keeps_nothing(signed, box, brokers, idle_daemons, monkeypatch):
    doc = verified(signed, sources=CENSYS_SOURCES)
    key_id = osint.add_key("lab-001", "censys", KEY_CANARY, doc)
    body = fixture("censys_host_example.json")

    def halted_mid_fetch(cmd, name, timeout, **_):
        box.cmds.append(cmd)
        audit.halt("lab-001", "drill", "tester")
        return subprocess.CompletedProcess(cmd, 137, envelope(CENSYS_REPLY, body), b"")

    monkeypatch.setattr(osint.container, "_container", halted_mid_fetch)
    result = go(box, call("censys", "ip_range", "198.51.100.7"), doc)
    assert result.status == "halted" and result.failure_class == failure.POLICY
    assert result.record is None and result.facts == 0 and entries(osint.FACTS) == []
    (q,) = entries(osint.QUERY)
    assert q["sent"] is True and q["key_id"] == key_id and q["broker_requests"] == 1 and q["response_sha256"] == hashlib.sha256(body).hexdigest()
    assert len(brokers.handed) == 1 and KEY_CANARY.decode() not in chain_text()


@needs_opa
def test_crtsh_rdap_and_mail_posture_entries_keep_their_shape(signed, box, brokers):
    # A source whose profile names no broker opens no key and starts no broker, and its start and queries gain no
    # key id and no broker count.
    answers = dns_answers()
    questions = ["MX example.com", "TXT example.com", "TXT _dmarc.example.com", "TXT _mta-sts.example.com", "TXT s1._domainkey.example.com", "TXT old._domainkey.example.com"]
    box.outputs = [
        envelope("certificates for %.example.com", fixture("crtsh_example.json")),
        envelope("domain example.com", fixture("rdap_domain_example.json")),
        b"".join(envelope(q, answers[q]) for q in questions),
    ]
    for c in (call(), call(tool="rdap"), call(tool="mail_posture")):
        assert go(box, c, verified(signed)).status == "done"
    starts, queries, facts = entries(audit.CALL_STARTED), entries(osint.QUERY), entries(osint.FACTS)
    assert len(starts) == 3 and len(queries) == 8 and len(facts) == 3
    for data in starts + queries:
        assert not [k for k in data if k == "key_id" or k.startswith("broker")], data
    # Each entry's whole key set, as main writes it for these sources, so a key added to or dropped from every entry
    # fails here as well as a broker key does.
    start_keys = ("address", "call_id", "daemon", "deadline", "lane", "plan", "run_id", "tool")
    query_keys = ("call_id", "daemon", "destination", "destination_address", "http_status", "question", "reasons", "request_bytes", "response_bytes", "response_sha256", "run_id", "sent", "source", "start_entry", "started", "status", "subject", "subject_kind")
    facts_keys = ("candidates", "evidence_sha256", "facts", "parse_ms", "people", "record", "record_sha256", "run_id", "source", "subject", "subject_kind")
    sources = ("crtsh", "rdap", "mail_posture")
    assert {(s["tool"], tuple(sorted(s))) for s in starts} == {(tool, start_keys) for tool in sources}
    assert {(q["source"], q["status"], tuple(sorted(q))) for q in queries} == {(source, "done", query_keys) for source in sources}
    assert {(f["source"], tuple(sorted(f))) for f in facts} == {(source, facts_keys) for source in sources}
    assert brokers.handed == []
    assert not any("--broker" in cmd for cmd in box.cmds)


# --- Shodan host lookups through the call's broker, the key as its query parameter ----------

SHODAN_SOURCES = ["crtsh", "rdap", "mail_posture", "shodan"]
SHODAN_REPLY = "host 198.51.100.20"
# Text a Shodan error body may carry; the lane copies none of it into the chain.
SHODAN_ERROR = b'{"error": "No information available for that IP. KNIGHTSHODANERRORTEXT"}'


def test_the_shodan_profile_runs_through_the_broker_and_declares_no_output():
    from knight import broker

    prof = profile.load("osint", "shodan")
    assert "output" not in prof.data
    assert prof.broker == {
        "host": "api.shodan.io", "method": "GET", "paths": ["/shodan/host/{subject}?minify=true"],
        "credential": {"query": "key"}, "accept": "application/json", "max_requests": 1, "subject": "address",
        "budget": {"requests": 100, "per_days": 30},
    }
    assert osint.source("shodan")["endpoints"] == [prof.broker["host"]]
    # One request every two seconds, under Shodan's stated one a second.
    assert osint.source("shodan")["rate"] == {"requests": 1, "per_seconds": 2}
    argv = prof.argv({}, {"broker.url": profile.BROKER_URL, "subject": SHODAN_SUBJECT, "subject_kind": "ip_range", "osint.interval_seconds": "2"})
    assert argv == ["shodan", *SHODAN_ARGS]
    assert prof.data["parser"] == osint.parser_name("shodan") == "shodan_host_v1"
    # The path the fetcher asks is the one path the broker forwards, and the broker, never the fetcher, adds the key.
    spec = broker.spec_for(prof, {"tool": "shodan", "subject": SHODAN_SUBJECT, "destination_address": PUBLIC}, "0123456789abcdef", until=datetime.now(UTC) + timedelta(minutes=5), interval=2.0)
    asked = fetcher().questions("shodan", "/", "ip_range", SHODAN_SUBJECT, [])
    assert spec.paths == tuple(q["path"] for q in asked) == ("/shodan/host/198.51.100.20?minify=true",)
    assert {q["accept"] for q in asked} == {spec.accept}
    assert (spec.query, spec.header, spec.scheme) == ("key", "", "")
    words = broker.broker_args(spec)
    assert words[words.index("--query") + 1] == "key" and "--header" not in words and "--scheme" not in words


def test_shodan_refuses_an_ipv6_subject_and_a_range(signed, box):
    # Shodan's host lookup takes one IPv4 address. An IPv6 subject the scope lists, or a range, is refused before the
    # gate with fixed text, with nothing resolved or started. The source cannot answer for it, so the refusal is class
    # infra_fatal and a run credential never counts it (it was class policy).
    doc = verified(signed, sources=SHODAN_SOURCES)
    doc["osint"]["subjects"]["ip_ranges"] = ["198.51.100.0/24", "2001:db8::/32"]
    for n, (subject, reason) in enumerate((("2001:db8::20", osint.IPV4_ONLY), ("198.51.100.0/24", osint.ONE_ADDRESS)), 1):
        result = go(box, call("shodan", "ip_range", subject), doc)
        assert result.status == "refused" and result.failure_class == failure.INFRA_FATAL and result.reasons == [reason]
        assert subject not in reason
        q = entries(osint.QUERY)
        assert len(q) == n and q[-1]["status"] == "refused" and q[-1]["sent"] is False
        assert q[-1]["failure_class"] == failure.INFRA_FATAL and not failure.counted(q[-1])
    # Censys takes an IPv6 address, so the rule is Shodan's alone.
    assert "censys" not in osint.IPV4_ONLY_SOURCES and "shodan" in osint.ONE_ADDRESS_SOURCES
    assert box.cmds == [] and box.guards == [] and "resolved" not in box.__dict__


@needs_opa
def test_a_shodan_lookup_runs_through_the_broker_and_keeps_its_facts(signed, box, brokers):
    doc = verified(signed, sources=SHODAN_SOURCES)
    key_id = osint.add_key("lab-001", "shodan", KEY_CANARY, doc)
    box.outputs = [envelope(SHODAN_REPLY, fixture("shodan_host_example.json"))]
    result = go(box, call("shodan", "ip_range", SHODAN_SUBJECT), doc)
    assert result.status == "done" and result.facts == 1, result.reasons
    ((spec, handed, _),) = brokers.handed
    assert handed == KEY_CANARY and spec.source == "shodan" and spec.host == "api.shodan.io"
    assert spec.paths == ("/shodan/host/198.51.100.20?minify=true",) and (spec.query, spec.header) == ("key", "")
    q = entries(osint.QUERY)[-1]
    assert q["status"] == "done" and q["key_id"] == key_id and q["destination"] == "api.shodan.io"
    assert KEY_CANARY.decode() not in chain_text()


@needs_opa
@pytest.mark.parametrize("status, cls, stopped", [
    (401, failure.OPERATOR, None),
    (403, failure.OPERATOR, 403),
    (404, failure.OPERATOR, None),
    (429, failure.INFRA_TRANSIENT, 429),
    (500, failure.INFRA_TRANSIENT, None),
    (503, failure.INFRA_TRANSIENT, None),
    (599, failure.INFRA_TRANSIENT, None),
    (418, None, None),
])
def test_each_shodan_status_is_classed_by_who_caused_it(signed, box, brokers, status, cls, stopped):
    # 401 and 403 are the operator's key or plan, 404 is a record Shodan does not hold: class operator, which a run
    # credential never counts. 429 and 5xx are Shodan's own load: infra_transient. Any other status fails as every
    # source's does. 403 and 429 still stop the source for the run, as they stop every source. The error text Shodan
    # sends is never copied into the chain.
    doc = verified(signed, sources=SHODAN_SOURCES)
    osint.add_key("lab-001", "shodan", KEY_CANARY, doc)
    box.outputs = [envelope(SHODAN_REPLY, SHODAN_ERROR, status=status)]
    result = go(box, call("shodan", "ip_range", SHODAN_SUBJECT), doc)
    assert result.status == "failed" and result.failure_class == cls and result.stopped == stopped
    q = entries(osint.QUERY)[-1]
    assert q["sent"] is True and q["http_status"] == status and q["status"] == "failed"
    assert q.get("failure_class") == cls and not failure.counted(q)
    if status in (401, 403, 404):
        assert result.reasons == q["reasons"] == [osint.SETUP_STATUSES["shodan"][status]]
        assert f"HTTP {status}" in result.reasons[0]
    else:
        assert result.reasons == [f"{SHODAN_REPLY}: HTTP {status}"]
    assert set(osint.SETUP_STATUSES["shodan"]) == {401, 403, 404}
    assert "KNIGHTSHODANERRORTEXT" not in chain_text() and "No information" not in chain_text()


# --- GA-297: a key's age, the broker's events and what knight osint queries shows of a brokered lookup ---------


def aged_key(monkeypatch, doc, days, key=KEY_CANARY):
    """Add the censys key as if `days` days ago: the chain's tool_key entry, the age's one clock, carries that time."""
    stamp = (datetime.now(UTC) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    with monkeypatch.context() as m:
        m.setattr(audit, "_now", lambda: stamp)
        return osint.add_key("lab-001", "censys", key, doc)


def logged(kind=None):
    """The engagement's event log, its rows of `kind` alone when given."""
    path = paths.home() / "events" / "engagements" / "lab-001" / "events.jsonl"
    rows = [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []
    return [r for r in rows if kind is None or r["kind"] == kind]


def events_text():
    folder = paths.home() / "events"
    return "".join(p.read_text() for p in sorted(folder.rglob("*")) if p.is_file()) if folder.exists() else ""


@needs_opa
@pytest.mark.parametrize(("max_days", "days", "outcome"), [
    (None, 90, "refused"), (None, 89, "done"), (30, 30, "refused"), (30, 29, "done"), (365, 200, "done"), (1, 1, "refused"),
], ids=["default-at-90", "default-under-90", "scope-at-30", "scope-under-30", "scope-365", "scope-1"])
def test_a_key_as_old_as_its_max_age_is_refused_before_the_source_lock(signed, box, brokers, monkeypatch, max_days, days, outcome):
    # A key's age runs from the chain's tool_key entry that added it, since the chain is signed and the event log is
    # neither signed nor kept whole. At 90 days, or the scope's osint.key_max_age_days, the lookup is refused
    # key_too_old, class operator, which no run credential counts, before the source's lock, with nothing started and
    # nothing sent. A lookup that runs names the max age it was held to in its start entry, and a refusal in its query.
    doc = verified(signed, sources=CENSYS_SOURCES, **({} if max_days is None else {"key_max_age_days": max_days}))
    key_id = aged_key(monkeypatch, doc, days)
    if outcome == "refused":
        monkeypatch.setattr(osint, "source_lock", no_source_lock)
    result = censys_lookup(box, doc)
    assert result.status == outcome, result.reasons
    limit = osint.KEY_MAX_AGE_DAYS if max_days is None else max_days
    if outcome == "refused":
        (q,) = entries(osint.QUERY)
        assert result.failure_class == failure.OPERATOR and q["reason_code"] == osint.KEY_TOO_OLD == "key_too_old"
        assert q["sent"] is False and q["key_id"] == key_id and not failure.counted(q)
        # The refusal names the max age it was held to, as a start entry does, so doctor reads it.
        assert q["key_max_age_days"] == limit
        assert key_id in result.reasons[0] and f"{limit} days" in result.reasons[0]
        assert entries(audit.CALL_STARTED) == [] and brokers.handed == [] and box.guards == [] and box.cmds == []
    else:
        (start,) = entries(audit.CALL_STARTED)
        assert start["key_id"] == key_id and start["key_max_age_days"] == limit
    assert osint.KEY_MAX_AGE_DAYS == 90 and osint.KEY_WARN_DAYS == 60


@needs_opa
@pytest.mark.parametrize("bad", [0, 366, -1, "30", True, 1.5, None])
def test_a_max_key_age_outside_1_to_365_refuses_the_lookup(signed, box, brokers, monkeypatch, bad):
    # The schema refuses such a value as the scope is checked; the lookup reads it again and fails closed, sending
    # nothing, rather than reading a bad value as no limit.
    doc = verified(signed, sources=CENSYS_SOURCES, key_max_age_days=bad)
    osint.add_key("lab-001", "censys", KEY_CANARY, doc)
    monkeypatch.setattr(osint, "source_lock", no_source_lock)
    result = censys_lookup(box, doc)
    assert result.status == "refused" and result.failure_class == failure.OPERATOR, result.reasons
    assert "key_max_age_days" in result.reasons[0]
    assert entries(audit.CALL_STARTED) == [] and brokers.handed == []


def test_the_scope_schema_takes_a_max_key_age_of_1_to_365_days():
    doc = yaml.safe_load(EXAMPLE.read_text())
    for good in (1, 90, 365):
        doc["scope"]["osint"]["key_max_age_days"] = good
        assert check_scope(doc) == [], good
    for bad in (0, 366, -5, "30", 1.5, True, None):
        doc["scope"]["osint"]["key_max_age_days"] = bad
        assert any("key_max_age_days" in p for p in check_scope(doc)), bad


@needs_opa
def test_a_brokered_lookup_logs_its_key_opened_and_each_refusal_code_with_its_path_class(signed, box, brokers):
    # The event log gets a key_opened once the key is handed to the broker, and one broker_refused per refusal code
    # the broker's report gives, with its count and the class of path that code means. Each names the source and the
    # call; none holds the key, the subject or the address.
    doc = verified(signed, sources=CENSYS_SOURCES)
    key_id = osint.add_key("lab-001", "censys", KEY_CANARY, doc)
    brokers.report = kbroker.Report(requests=3, refused={"path": 2, "body": 1}, complete=True, unstopped=False)
    assert censys_lookup(box, doc).status == "done"
    (start,) = entries(audit.CALL_STARTED)
    (opened,) = logged("key_opened")
    assert opened["data"] == {"source": "censys", "key_id": key_id} and opened["call_id"] == start["call_id"]
    assert opened["engagement"] == "lab-001" and opened["category"] == "notice"
    refused = sorted((r["data"]["code"], r["data"]["path_class"], r["data"]["count"]) for r in logged("broker_refused"))
    assert refused == [("body", "listed", 1), ("path", "off_list", 2)]
    assert {r["call_id"] for r in logged("broker_refused")} == {start["call_id"]}
    assert logged("broker_report_lost") == [] and logged("key_budget_spent") == []
    text = events_text()
    assert KEY_CANARY.decode() not in text and "198.51.100.7" not in text and PUBLIC not in text


@needs_opa
@pytest.mark.parametrize("where", ["garbled", "cut-off"])
def test_a_lost_broker_report_is_logged_as_lost_with_no_count(signed, box, brokers, monkeypatch, where):
    doc = verified(signed, sources=CENSYS_SOURCES)
    osint.add_key("lab-001", "censys", KEY_CANARY, doc)
    brokers.report = kbroker.Report(requests=0, refused={"path": 4}, complete=False, unstopped=False, garbled=where == "garbled")
    if where == "cut-off":
        def timed_out(cmd, name, timeout, **_):
            box.cmds.append(cmd)
            raise osint.container.RunError(f"tool did not finish in {timeout} seconds and was killed") from subprocess.TimeoutExpired(cmd, timeout)

        monkeypatch.setattr(osint.container, "_container", timed_out)
    censys_lookup(box, doc)
    (start,) = entries(audit.CALL_STARTED)
    (lost,) = logged("broker_report_lost")
    assert lost["data"] == {"source": "censys"} and lost["call_id"] == start["call_id"]
    assert logged("broker_refused") == [] and len(logged("key_opened")) == 1


@needs_opa
def test_a_spent_key_budget_is_logged_with_its_key_id(signed, box, brokers, monkeypatch):
    doc = verified(signed, sources=CENSYS_SOURCES)
    key_id = osint.add_key("lab-001", "censys", KEY_CANARY, doc)
    budgeted(monkeypatch, requests=1)
    assert censys_lookup(box, doc).status == "done"
    assert logged("key_budget_spent") == []
    assert censys_lookup(box, doc).status == "refused"
    (spent,) = logged("key_budget_spent")
    assert spent["data"] == {"source": "censys", "key_id": key_id} and spent["category"] == "notice"
    assert len(logged("key_opened")) == 1


@needs_opa
def test_osint_queries_shows_each_brokered_lookups_key_id_and_counts(signed, box, brokers, capsys):
    # knight osint queries gives a brokered lookup's key id and what its broker reported, in text and in --json, and
    # nothing derived from the key: the key id is a random token the key file names in the clear.
    doc = verified(signed, sources=CENSYS_SOURCES)
    key_id = osint.add_key("lab-001", "censys", KEY_CANARY, doc)
    brokers.report = kbroker.Report(requests=3, refused={"path": 2, "body": 1}, complete=True, unstopped=False)
    assert censys_lookup(box, doc).status == "done"
    brokers.report = kbroker.Report(requests=0, refused={}, complete=False, unstopped=False, garbled=True)
    assert censys_lookup(box, doc).status == "done"
    capsys.readouterr()
    assert cli.main(["osint", "queries", "lab-001", "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    brokered = [r for r in rows if r.get("key_id") is not None]
    assert brokered and {r["key_id"] for r in brokered} == {key_id}
    assert {(r.get("broker_requests"), json.dumps(r.get("broker_refused"), sort_keys=True), r.get("broker_report")) for r in brokered} == {
        (3, '{"body": 1, "path": 2}', None), (None, "null", "lost")}
    assert cli.main(["osint", "queries", "lab-001"]) == 0
    out = capsys.readouterr().out
    assert f"key {key_id}: the broker forwarded 3 requests and refused body 1, path 2" in out
    assert f"key {key_id}: the broker's report was lost, so its counts are unknown" in out
    assert KEY_CANARY.decode() not in out


@needs_opa
def test_knight_status_counts_an_engagements_broker_events_from_the_event_log(signed, box, brokers, monkeypatch, capsys):
    # knight status reads the engagement's event log, the file and its one rotated copy, and counts each broker event
    # kind; it says the counts cover only what the log still keeps, since the log rotates and is not signed. A line
    # that does not fit the event schema is not counted, and a log that is a link is never followed.
    doc = verified(signed, sources=CENSYS_SOURCES)
    osint.add_key("lab-001", "censys", KEY_CANARY, doc)
    capsys.readouterr()
    assert cli.main(["status", "lab-001"]) == 0
    assert "broker events" not in capsys.readouterr().out
    # A directory where the rotated copy sits is passed over, not read.
    log = paths.home() / "events" / "engagements" / "lab-001" / "events.jsonl"
    log.with_name(log.name + ".1").mkdir(parents=True)
    assert cli.main(["status", "lab-001"]) == 0
    assert "broker events" not in capsys.readouterr().out
    log.with_name(log.name + ".1").rmdir()
    brokers.report = kbroker.Report(requests=3, refused={"path": 2, "body": 1}, complete=True, unstopped=False)
    assert censys_lookup(box, doc).status == "done"
    opened = next(json.loads(x) for x in log.read_text().splitlines() if json.loads(x)["kind"] == "key_opened")
    with log.open("a") as fh:
        fh.write('{"kind": "key_budget_spent", "data": {}}\n')
        # An event of another engagement in this file is not counted for this one.
        fh.write(json.dumps({**opened, "engagement": "lab-002"}) + "\n")
    capsys.readouterr()
    assert cli.main(["status", "lab-001"]) == 0
    out = capsys.readouterr().out
    line = "  broker events the event log still keeps: key_opened 1, broker_refused 2, broker_report_lost 0, key_budget_spent 0"
    assert line in out.splitlines(), out
    # A log another user owns is not read.
    uid = os.getuid()
    with monkeypatch.context() as m:
        m.setattr(cli.os, "getuid", lambda: uid + 1)
        capsys.readouterr()
        assert cli.main(["status", "lab-001"]) == 0
        assert "broker events" not in capsys.readouterr().out
    rotated = log.with_name(log.name + ".1")
    log.rename(rotated)
    log.symlink_to(rotated)
    capsys.readouterr()
    assert cli.main(["status", "lab-001"]) == 0
    assert line in capsys.readouterr().out.splitlines()


def test_a_key_whose_added_time_cannot_be_read_fails_closed_and_the_warning_comes_at_two_thirds_of_a_low_max():
    # A verified chain always gives a time; a hand-made entry list stands in for one that does not, so a key whose age
    # cannot be told is refused and named, never read as new.
    key_id = "0123456789abcdef"
    added = {"kind": osint.TOOL_KEY_ENTRY, "time": "not a time", "data": {"op": "added", "source": "censys", "key_id": key_id, "replaced": None}}
    at = datetime.now(UTC)
    why = osint.key_age_refusal([added], "censys", key_id, 90, at)
    assert why is not None and key_id in why and "knight osint key add" in why
    assert osint.key_age_refusal([{**added, "time": at.strftime("%Y-%m-%dT%H:%M:%S.%fZ")}], "censys", key_id, 90, at) is None
    (named,) = doctor._broker_problems("lab-001", [added], at, {"censys": True})
    assert key_id in named and osint.KEY_TOO_OLD in named
    assert [osint.key_warn_days(n) for n in (1, 30, 89, 90, 365)] == [0, 20, 59, 60, 60]


def test_a_key_is_refused_from_the_instant_it_is_its_max_age_old():
    key_id = "0123456789abcdef"
    added_at = datetime(2026, 11, 6, 9, 0, 0, tzinfo=UTC)
    added = {"kind": osint.TOOL_KEY_ENTRY, "time": added_at.strftime("%Y-%m-%dT%H:%M:%S.%fZ"), "data": {"op": "added", "source": "censys", "key_id": key_id, "replaced": None}}
    for max_days in (1, 30, 90, 365):
        edge = added_at + timedelta(days=max_days)
        assert osint.key_age_refusal([added], "censys", key_id, max_days, edge - timedelta(microseconds=1)) is None
        assert f"at most {max_days} days" in osint.key_age_refusal([added], "censys", key_id, max_days, edge)
    # Another source's entry, or another key id's, says nothing of this key's age.
    other = [{**added, "data": {**added["data"], "source": "shodan"}}, {**added, "data": {**added["data"], "key_id": "f" * 16}}]
    assert "no time" in osint.key_age_refusal(other, "censys", key_id, 90, added_at)


def test_osint_queries_says_which_of_three_things_a_brokered_query_holds():
    key_id = "0123456789abcdef"
    assert cli._broker_line({"key_id": key_id, "broker_report": osint.BROKER_REPORT_LOST}) == f"key {key_id}: the broker's report was lost, so its counts are unknown"
    assert cli._broker_line({"key_id": key_id, "sent": False}) == f"key {key_id}: no broker report, as this query was written before its broker reported"
    assert cli._broker_line({"key_id": key_id, "broker_requests": 0, "broker_refused": {}}) == f"key {key_id}: the broker forwarded 0 requests and refused none"
    assert cli._broker_line({"key_id": key_id, "broker_requests": 2, "broker_refused": {"target": 1}}) == f"key {key_id}: the broker forwarded 2 requests and refused target 1"


# --- The catalog names the parser that reads each source's replies --------------
# Each test below failed before its fix: osint.parser_name picked the parser by the tool's name, and any source it did
# not know was read by rdap_json_v1.


def answered_with(question: str, body: str) -> list[dict]:
    return [{"question": question, "status": 200, "body": fixture(body)}]


def test_every_osint_source_names_a_registered_osint_parser():
    from knight import parsers, tools

    catalog = tools.catalog()
    # A program of another maker is no lookup of Knight's own, and osint.source refuses it (tests/test_services.py).
    sources = [name for name, t in catalog.items() if t.get("lanes") == ["osint"] and "program" not in t["osint"]]
    assert {"crtsh", "rdap", "mail_posture", "censys", "shodan"} <= set(sources)
    for tool in sources:
        name = osint.source(tool)["parser"]
        assert parsers.REGISTRY[name].kind == "osint", tool
        assert osint.parser_name(tool) == name, tool
        assert profile.load("osint", tool).data["parser"] == name, tool


def test_a_source_with_no_parser_in_the_catalog_is_refused_and_not_read_as_rdap(
    monkeypatch,
):
    # A lookup is refused on this before anything is sent:
    # test_a_source_the_catalog_names_no_usable_parser_for_is_refused_before_anything_is_sent.
    bare = {k: v for k, v in osint.source("rdap").items() if k != "parser"}
    refused = "the catalog names no registered osint parser for 'newsrc'"
    for name in (None, "nmap_xml_v1", "rdap_json_vq", ["rdap_json_v1"]):
        src = bare if name is None else {**bare, "parser": name}
        monkeypatch.setattr(osint, "source", lambda tool, src=src: src)
        with pytest.raises(osint.OsintError, match=refused):
            osint.parser_name("newsrc")


def test_a_reply_is_read_by_the_parser_the_catalog_names(monkeypatch):
    real = osint.source

    def source(tool):
        return (
            {**real(tool), "parser": "crtsh_json_v1"} if tool == "rdap" else real(tool)
        )

    monkeypatch.setattr(osint, "source", source)
    # The profile names the same parser, as parser_name requires of the two.
    data = dict(profile.load("osint", "rdap").data, parser="crtsh_json_v1")
    real_load = profile.load
    monkeypatch.setattr(
        profile,
        "load",
        lambda lane, tool, root=None, catalog_profile=None: (
            profile.Profile(data)
            if (lane, tool) == ("osint", "rdap")
            else real_load(lane, tool, root, catalog_profile)
        ),
    )
    envs = answered_with("domain example.com", "crtsh_example.json")
    red = osint_parse.Redactor(KEY, "redact")
    out = osint._facts(
        osint.parser_name("rdap"), envs, "example.com", "domain", [], red
    )
    # Names from a crt.sh body, read by crtsh_json_v1 though the source is rdap.
    assert {f["kind"] for f in out["facts"]} == {"name"}
    assert out["counts"]["certificates"] == 5
    assert osint.parser_name("rdap") == "crtsh_json_v1"


def test_the_osint_entry_point_refuses_a_tool_or_unknown_parser_name():
    from knight import parsers

    red = osint_parse.Redactor(KEY, "redact")
    body = {"certificates for %.example.com": fixture("crtsh_example.json")}
    for name in ("nmap_xml_v1", "crtsh_json_vq"):
        with pytest.raises(parse.ParseError, match=name):
            parsers.facts(name, body, "example.com", "domain", [], red)
    # With no reply body a source other than mail_posture has nothing to read, as before.
    empty = parsers.facts("rdap_json_v1", {}, "example.com", "domain", [], red)
    assert empty == {"facts": [], "counts": {}}
    out = parsers.facts("crtsh_json_v1", body, "example.com", "domain", [], red)
    assert out["counts"]["certificates"] == 5


# --- More cases ------------------------------------------------------
# Each test below failed before its fix.


@pytest.mark.parametrize(
    "parser",
    [None, "nmap_xml_v1", "crtsh_json_vq"],
    ids=["none", "tool", "unregistered"],
)
def test_a_source_the_catalog_names_no_usable_parser_for_is_refused_before_anything_is_sent(
    signed, box, monkeypatch, parser
):
    # The parser name was read only after the fetch, so a source with no usable parser cleared the gate, sent every
    # question and wrote its queries before the lookup raised OsintError out of the lane.
    asked = []
    monkeypatch.setattr(
        gate,
        "ask",
        lambda call, scope, root=None: asked.append(call) or gate.Decision(True, []),
    )
    real = osint.source
    bare = {k: v for k, v in real("crtsh").items() if k != "parser"}
    changed = bare if parser is None else {**bare, "parser": parser}
    monkeypatch.setattr(
        osint, "source", lambda tool: changed if tool == "crtsh" else real(tool)
    )
    box.outputs = [
        envelope("certificates for %.example.com", fixture("crtsh_example.json"))
    ]
    result = go(box, call(), verified(signed))
    assert result.status == "refused" and result.failure_class == failure.INFRA_FATAL
    assert result.reasons == [
        "the catalog names no registered osint parser for 'crtsh'"
    ]
    assert (
        asked == []
        and box.cmds == []
        and box.guards == []
        and "resolved" not in box.__dict__
    )
    (q,) = entries(osint.QUERY)
    assert q["status"] == "refused" and q["failure_class"] == failure.INFRA_FATAL
    assert entries(osint.FACTS) == []


def test_a_lookup_reads_the_catalog_for_its_parser_once(signed, box, monkeypatch):
    # The parser name was read from the catalog three times after the fetch: for the parse, the field check and the
    # record, so a catalog that changed during the lookup could seal a record naming a parser other than the one run.
    # Here the catalog's crt.sh map names crtsh_json_v1 the first time its parser is read and rdap_json_v1 every time
    # after, so any later read, through parser_name or the map itself, would change the record or what reads the reply.
    # Failed before its fix: the test counted only calls to parser_name, so
    # a lookup that read the map's parser a second time by another path still passed.
    allow_every_call(monkeypatch)
    reads = []

    class Changing(dict):
        def _parser(self):
            reads.append("parser")
            return "crtsh_json_v1" if len(reads) == 1 else "rdap_json_v1"

        def __getitem__(self, key):
            return self._parser() if key == "parser" else super().__getitem__(key)

        def get(self, key, default=None):
            return self._parser() if key == "parser" else super().get(key, default)

    real = osint.source
    monkeypatch.setattr(
        osint,
        "source",
        lambda tool: Changing(real(tool)) if tool == "crtsh" else real(tool),
    )
    box.outputs = [
        envelope("certificates for %.example.com", fixture("crtsh_example.json"))
    ]
    result = go(box, call(), verified(signed))
    assert result.status == "done", result.reasons
    record = sealed.body(result.record)
    assert record["parser"] == "crtsh_json_v1"
    assert record["facts"] and {f["kind"] for f in record["facts"]} == {"name"}
    assert reads == ["parser"]


def test_a_catalog_parser_the_profile_does_not_name_is_refused(
    signed, box, monkeypatch
):
    # The profile's parser is the one bound into exec_sha256, and only check_repo held the catalog's equal to it, so a
    # catalog edited in an installed tree had a reply read by a parser the bound profile does not name.
    real = osint.source

    def source(tool):
        return (
            {**real(tool), "parser": "crtsh_json_v1"} if tool == "rdap" else real(tool)
        )

    monkeypatch.setattr(osint, "source", source)
    said = "the catalog names osint parser 'crtsh_json_v1' for 'rdap', and its profile names 'rdap_json_v1'"
    with pytest.raises(osint.OsintError, match=said):
        osint.parser_name("rdap")
    allow_every_call(monkeypatch)
    result = go(box, call(tool="rdap"), verified(signed))
    assert result.status == "refused" and result.failure_class == failure.INFRA_FATAL
    assert result.reasons == [said] and box.cmds == [] and entries(osint.FACTS) == []
    # A profile that cannot be read names no parser, so the lookup is refused too.
    monkeypatch.setattr(osint, "source", real)

    def unreadable(lane, tool, root=None, catalog_profile=None):
        raise profile.ProfileError("no usable profile for osint/rdap")

    monkeypatch.setattr(profile, "load", unreadable)
    with pytest.raises(osint.OsintError, match="no usable profile for osint/rdap"):
        osint.parser_name("rdap")


# A catalog the strict reader refuses (tools.CatalogError) gives a lookup one
# osint_query refusal with the code catalog_refused and run.py's fixed words, and nothing of the catalog reaches the
# chain. Planted here: an entry whose name holds an escape sequence and a 300 character string, with endpoint_bound set
# to the same kind of text, so CatalogError's message names that entry. Failed before: knight osint run raised
# CatalogError out of osint.execute with nothing recorded. Under the dispatcher the lookup's in-memory reasons held
# "CatalogError: " and the message, and the chain held no osint_query entry at all: osint.record_refusal raised in
# _is_source and dispatch.raised dropped it as best effort. So the dispatcher test failed first on its reasons and on
# the missing entry, and its check that no planted text reaches the chain passed before the fix too; the case where
# that check can fail is a catalog refused after the source read, which no test here plants.
CATALOG_NAME_LONG, CATALOG_VALUE_LONG = "N" * 300, "V" * 300
PLANTED_ENTRY = f'    "evil\\x1b[31m{CATALOG_NAME_LONG}":\n      endpoint_bound: "\\e[31m{CATALOG_VALUE_LONG}"\n'
PLANTED_TEXT = ("\x1b", "\\u001b", "\\e[31m", CATALOG_NAME_LONG, CATALOG_VALUE_LONG, "evil")


def planted_catalog(tmp_path, planted: str = PLANTED_ENTRY) -> Path:
    """The root of a copy of catalog/ whose tools.yaml has `planted` written before crt.sh's entry."""
    root = tmp_path / "repo"
    shutil.copytree(ROOT / "catalog", root / "catalog")
    path = root / "catalog" / "tools.yaml"
    text = path.read_text(encoding="utf-8")
    # The entry at the start of its line: a program's row for the same service stands deeper in the file.
    assert text.count("\n    crtsh:\n") == 1
    path.write_text(text.replace("\n    crtsh:\n", "\n" + planted + "    crtsh:\n"), encoding="utf-8")
    return root


def refused_catalog(tmp_path, monkeypatch) -> None:
    """Every catalog read reads a copy of catalog/ with PLANTED_ENTRY before crt.sh's entry; the gate is never asked."""
    root = planted_catalog(tmp_path)
    monkeypatch.setattr(osint.tools, "repo_root", lambda: root)
    with pytest.raises(osint.tools.CatalogError, match="endpoint_bound must be true or false") as caught:
        osint.tools.catalog()
    # The message names the planted entry, so each check below that the planted text reaches no entry and no output
    # can fail: a message that stopped naming the tool would leave those checks with nothing to find.
    assert "\x1b" in str(caught.value) and CATALOG_NAME_LONG in str(caught.value) and "evil" in str(caught.value)
    monkeypatch.setattr(gate, "ask", lambda *a, **k: pytest.fail("the gate was asked about a lookup under a refused catalog"))


def assert_one_catalog_refusal(box, planted: tuple[str, ...] = PLANTED_TEXT) -> None:
    (q,) = entries(osint.QUERY)
    assert q["status"] == "refused" and q["sent"] is False and q["failure_class"] == failure.POLICY
    assert q["reasons"] == [run.CATALOG_REFUSED_REASON] and q["reason_code"] == run.CATALOG_REFUSED
    # Recorded as the lane's own source only when the catalog says so, and a refused catalog says nothing.
    assert q["source"] == osint.WITHHELD
    written = chain_text()
    assert [s for s in planted if s in written] == []
    assert entries(osint.FACTS) == [] and [e["kind"] for e in audit.read("lab-001")].count(osint.QUERY) == 1
    assert box.cmds == [] and box.guards == [] and "resolved" not in box.__dict__ and box.sleeps == []


def test_knight_osint_run_on_a_refused_catalog_records_one_fixed_refusal(signed, box, monkeypatch, capsys, tmp_path):
    path, public = signed
    refused_catalog(tmp_path, monkeypatch)
    argv = ["osint", "run", "--scope", str(path), "--pub", str(public), "--run-id", "r1", "--source", "crtsh", "--kind", "domain", "--subject", "example.com"]
    assert cli.main(argv) == 2
    out = capsys.readouterr()
    assert out.out.splitlines()[:2] == ["refused", f"  - {run.CATALOG_REFUSED_REASON}"]
    assert [s for s in PLANTED_TEXT if s in out.out + out.err] == []
    assert_one_catalog_refusal(box)


def test_a_lookup_under_the_dispatcher_on_a_refused_catalog_records_the_same_fixed_refusal(signed, box, monkeypatch, tmp_path):
    refused_catalog(tmp_path, monkeypatch)
    results = dispatch.execute_many([call()], verified(signed), signed[1], workers=1)
    assert results[0].status == "refused" and results[0].reasons == [run.CATALOG_REFUSED_REASON]
    assert results[0].failure_class == failure.POLICY and results[0].queries == 1
    assert_one_catalog_refusal(box)


# One call where two rules meet: _keep_raised asks _is_source which tool name a raised lookup's secrets go to loot
# under, and _is_source says False for a catalog the strict reader refuses. So the text is kept sealed, its secret is
# moved to loot under WITHHELD, and no byte of the secret is in the sealed object. Failed before: the same lookup
# raised in _is_source and recorded no osint_query at all.
RAISED_SECRET = "KNIGHTCANARYTOKEN0815"
LOOT_HANDLE = re.compile(r"\{loot:([a-z_]+):(L-[0-9a-f]{12})\}")


def test_a_raised_lookup_under_a_refused_catalog_keeps_its_text_and_sends_its_secret_to_loot_as_withheld(signed, monkeypatch, tmp_path):
    sealed.key("lab-001")
    refused_catalog(tmp_path, monkeypatch)
    said = f"the source wrote /account?token={RAISED_SECRET} here"

    def broken(c, *a, **k):
        raise RuntimeError(said)

    monkeypatch.setattr(osint, "execute", broken)
    (result,) = dispatch.execute_many([call()], verified(signed), signed[1], workers=1)
    assert result.status == "refused" and result.reasons == ["the call raised RuntimeError out of its lane"]
    (q,) = entries(osint.QUERY)
    assert (q["source"], q["reason_code"], q["detail_kept"]) == (osint.WITHHELD, osint.LANE_RAISED, True)
    body = sealed.evidence_bytes("lab-001", q["detail_sha256"])
    assert RAISED_SECRET.encode() not in body
    error = json.loads(body)["error"]
    ((kind, handle),) = LOOT_HANDLE.findall(error)
    assert error == f"RuntimeError: the source wrote /account?token={{loot:{kind}:{handle}}} here"
    # The one loot row, opened with the engagement's key against the bytes it must hold: its tool is WITHHELD.
    (path,) = records.loot_dir("lab-001").iterdir()
    plain = (json.dumps({"handle": handle, "kind": kind, "value": RAISED_SECRET, "first_run": "r1", "tool": osint.WITHHELD},
                        indent=2, sort_keys=True) + "\n").encode()
    with keystore.unwrapped("lab-001", keystore.configured()) as keys:
        opened = evidence.open_(keys.private_key, path.read_bytes(), evidence.Header("lab-001", "loot"), hashlib.sha256(plain).hexdigest())
    assert opened == plain
    assert RAISED_SECRET not in chain_text()


# The branch of osint._execute that J1 rewrote beside the catalog refusal keeps its own
# fixed reason, its policy class and no reason code for a tool the catalog lists outside the osint lane and for one it
# does not list, and the gate is never asked. Passed before and after: it pins the words the blocking mutation needs a
# test for, so a change that sends such a tool down the catalog refusal or rewords it fails here.
@pytest.mark.parametrize("tool", ["nmap", "Jane Doe"])
def test_a_tool_that_is_no_osint_source_keeps_its_fixed_reason_and_no_reason_code(signed, box, monkeypatch, tool):
    monkeypatch.setattr(gate, "ask", lambda *a, **k: pytest.fail("the gate was asked about a tool that is no osint source"))
    result = go(box, {**call(), "tool": tool}, verified(signed))
    assert result.status == "refused" and result.reasons == ["the call names no osint source in the catalog"]
    assert result.failure_class == failure.POLICY and result.queries == 1
    (q,) = entries(osint.QUERY)
    assert q["status"] == "refused" and q["sent"] is False and q["failure_class"] == failure.POLICY
    assert q["reasons"] == ["the call names no osint source in the catalog"] and "reason_code" not in q
    assert q["source"] == osint.WITHHELD
    assert entries(osint.FACTS) == [] and box.cmds == [] and box.guards == [] and box.sleeps == []


# A catalog that cannot be read at all, as well as one the strict reader
# refuses, gives a lookup one osint_query refusal with the code catalog_refused and run.py's fixed words, and nothing
# of its error reaches the entry or the output. The comment above the first test below says how each case failed first.
UNREADABLE = ("yaml_syntax", "os_error", "bad_utf8")


def unreadable_catalog(tmp_path, monkeypatch, how: str) -> tuple[str, ...]:
    """Every catalog read reads a copy of catalog/ that cannot be read in the way `how` names; the gate is never asked.

    Gives back the pieces of the read's error message (for a YAML syntax error, its cause's), each checked to be in it,
    that must reach no entry and no output.
    """
    if how == "yaml_syntax":
        root = planted_catalog(tmp_path, f"    evil\\e[31m: @{CATALOG_VALUE_LONG}\n")
        named: tuple[str, ...] = ("evil", "\\e[31m", "@VVVV", "cannot start any token")
    elif how == "bad_utf8":
        root = planted_catalog(tmp_path, "    evil: placeholder\n")
        path = root / "catalog" / "tools.yaml"
        path.write_bytes(path.read_bytes().replace(b"evil: placeholder", b"evil\xff: placeholder"))
        named = ("0xff", "codec", "invalid start byte")
    else:
        root = planted_catalog(tmp_path, "")
        path = root / "catalog" / "tools.yaml"
        path.unlink()
        path.mkdir()
        named = (str(root), "Errno", "Is a directory")
    monkeypatch.setattr(osint.tools, "repo_root", lambda: root)
    with pytest.raises(run.CATALOG_UNREAD) as caught:
        osint.tools.catalog()
    # An error of the YAML library call is a CatalogError in fixed words, the library's error its cause.
    assert isinstance(caught.value, osint.tools.CatalogError) is (how == "yaml_syntax")
    error = caught.value.__cause__ if how == "yaml_syntax" else caught.value
    assert [s for s in named if s not in str(error)] == []
    monkeypatch.setattr(gate, "ask", lambda *a, **k: pytest.fail("the gate was asked about a lookup under an unreadable catalog"))
    return named


# How each case failed first, at 755e5bbb: knight osint run raised the error out of cli.main, a ScannerError from the
# source read in _execute, and an IsADirectoryError and a UnicodeDecodeError from refuse() in the outer handlers of
# that block, whose _is_source read the catalog again. Under the dispatcher, the lookup's reasons held the error's type
# name and its text, the planted line and the catalog's path included, where the fixed words belong.
@pytest.mark.parametrize("how", UNREADABLE)
def test_knight_osint_run_on_a_catalog_that_cannot_be_read_records_one_fixed_refusal(signed, box, monkeypatch, capsys, tmp_path, how):
    path, public = signed
    named = unreadable_catalog(tmp_path, monkeypatch, how)
    argv = ["osint", "run", "--scope", str(path), "--pub", str(public), "--run-id", "r1", "--source", "crtsh", "--kind", "domain", "--subject", "example.com"]
    assert cli.main(argv) == 2
    out = capsys.readouterr()
    assert out.out.splitlines()[:2] == ["refused", f"  - {run.CATALOG_REFUSED_REASON}"]
    assert [s for s in named if s in out.out + out.err] == []
    assert_one_catalog_refusal(box, PLANTED_TEXT + named)


@pytest.mark.parametrize("how", UNREADABLE)
def test_a_lookup_under_the_dispatcher_on_a_catalog_that_cannot_be_read_records_the_same_fixed_refusal(signed, box, monkeypatch, tmp_path, how):
    named = unreadable_catalog(tmp_path, monkeypatch, how)
    results = dispatch.execute_many([call()], verified(signed), signed[1], workers=1)
    assert results[0].status == "refused" and results[0].reasons == [run.CATALOG_REFUSED_REASON]
    assert results[0].failure_class == failure.POLICY and results[0].queries == 1
    assert_one_catalog_refusal(box, PLANTED_TEXT + named)


# A catalog value the YAML library cannot build (test_run.UNBUILT) gives a lookup one osint_query refusal with the code
# catalog_refused and run.py's fixed words, and nothing planted reaches the entry, the result or the output. Failed
# before: the library's ValueError or IndexError, which neither _execute's catch nor _is_source's names, left knight
# osint run uncaught, and under the dispatcher the lookup's reasons held the error's type name and its text.
@pytest.mark.parametrize("entry", ["knight osint run", "the dispatcher"])
@pytest.mark.parametrize("value", UNBUILT)
def test_a_lookup_on_a_catalog_value_the_yaml_library_cannot_build_records_one_fixed_refusal(signed, box, monkeypatch, capsys, tmp_path, value, entry):
    root = planted_catalog(tmp_path, unbuilt_entry(UNBUILT[value]))
    monkeypatch.setattr(osint.tools, "repo_root", lambda: root)
    monkeypatch.setattr(gate, "ask", lambda *a, **k: pytest.fail("the gate was asked about a lookup under a refused catalog"))
    if entry == "knight osint run":
        path, public = signed
        argv = ["osint", "run", "--scope", str(path), "--pub", str(public), "--run-id", "r1", "--source", "crtsh", "--kind", "domain", "--subject", "example.com"]
        assert cli.main(argv) == 2
        out = capsys.readouterr()
        assert out.out.splitlines()[:2] == ["refused", f"  - {run.CATALOG_REFUSED_REASON}"]
        said = out.out + out.err
    else:
        results = dispatch.execute_many([call()], verified(signed), signed[1], workers=1)
        assert results[0].status == "refused" and results[0].reasons == [run.CATALOG_REFUSED_REASON]
        assert results[0].failure_class == failure.POLICY and results[0].queries == 1
        said = repr(results[0])
    assert [s for s in UNBUILT_TEXT if s in said] == []
    assert_one_catalog_refusal(box, PLANTED_TEXT + UNBUILT_TEXT)


# A lookup makes one tools.catalog read, at osint.source in _execute, and parser_name and source_lock make none after
# it: its parser and its rate bound come from that read. A counting stand-in for tools.catalog serves the sound catalog
# on its first read and the planted, refused one on every read after it. A read osint._is_source makes to record a
# query's source is not the lookup's own and is not counted; it reads the swapped catalog, so the lookup's one query
# records its source as withheld. The stand-in sees only the tools.catalog route: the egress port (profile._osint_port,
# which reads the file's bytes itself) and both gate.ask calls (OPA loads catalog/ from disk) read the file again by
# routes it does not see, and are served the sound file here. The test after this one swaps the file itself.
# Failed first at 755e5bbb: parser_name read the swapped catalog and raised CatalogError, which _execute does not
# catch, so the lookup was refused, not done, and its reasons were "CatalogError: " and the message, with the escape
# character, the 300 character name and "evil"; dispatch.raised once wrote the same
# reasons into the chain's osint_query entry.
@needs_opa
def test_parser_name_and_source_lock_make_no_tools_catalog_read_after_the_lookups_source_read(signed, box, monkeypatch, tmp_path):
    sound = osint.source("crtsh")
    parser, bound = osint.parser_name("crtsh"), osint.interval_seconds(sound) + osint.SOURCE_LOCK_SLACK_SECONDS
    planted = planted_catalog(tmp_path)
    real_catalog, real_wait = osint.tools.catalog, osint.audit.wait_lock
    reads: list[str] = []
    served: list[Path | None] = []
    bounds: list[float] = []

    def counting(root=None):
        if not any(frame.name == "_is_source" for frame in traceback.extract_stack()):
            reads.append(traceback.extract_stack()[-2].name)
        served.append(root if not served else planted)
        return real_catalog(served[-1])

    def waiting(fd, operation, seconds, what):
        if what == "the lock of source crtsh":
            bounds.append(seconds)
        return real_wait(fd, operation, seconds, what)

    monkeypatch.setattr(osint.tools, "catalog", counting)
    monkeypatch.setattr(osint.audit, "wait_lock", waiting)
    monkeypatch.setattr(osint.socket, "getaddrinfo", lambda host, port, **_: [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", (PUBLIC, port, 0, 0))])
    box.outputs = [crtsh_reply(fixture("crtsh_example.json"))]
    results = dispatch.execute_many([call()], verified(signed), signed[1], workers=1)
    assert results[0].status == "done", results[0].reasons
    assert reads == ["source"]
    assert sealed.body(results[0].record)["parser"] == parser
    assert bounds == [bound]
    cmd = box.cmds[0]
    assert cmd[cmd.index("--interval") + 1] == f"{osint.interval_seconds(sound):g}"
    assert [s for s in PLANTED_TEXT if s in chain_text()] == []
    (q,) = entries(osint.QUERY)
    assert q["status"] == "done" and q["sent"] is True and q["source"] == osint.WITHHELD
    assert "reason_code" not in q


# The file itself swapped after the lookup's one tools.catalog read. tools and profile
# read a copy of catalog/ and profiles/, and right after the first tools.catalog read, which is osint.source's, the
# copy's tools.yaml is rewritten with PLANTED_ENTRY. profile._osint_port then reads the swapped file, which the strict
# reader refuses, and gives no port, so the lookup is refused on the egress port before the gate is asked. That is
# what a real swap does today: the refusal's words say the catalog gives no port 443, though the swapped catalog does
# give one, and one read of the bytes for the gate and the port as well is not built. Passed before and after: it pins
# that no planted text reaches the chain or the result, that nothing is sent and that the gate is not asked, so a
# change to _osint_port that let catalog text through, or let the lookup reach the gate on the swapped file, fails here.
def test_a_catalog_file_swapped_after_the_lookups_source_read_puts_no_catalog_text_in_the_chain(signed, box, monkeypatch, tmp_path):
    repo = tmp_path / "repo"
    shutil.copytree(ROOT / "catalog", repo / "catalog")
    shutil.copytree(ROOT / "profiles", repo / "profiles")
    swapped = (planted_catalog(tmp_path / "planted") / "catalog" / "tools.yaml").read_bytes()
    real_catalog = osint.tools.catalog
    reads: list[str] = []

    def swapping(root=None):
        if not any(frame.name == "_is_source" for frame in traceback.extract_stack()):
            reads.append(traceback.extract_stack()[-2].name)
        served = real_catalog(root)
        (repo / "catalog" / "tools.yaml").write_bytes(swapped)
        return served

    monkeypatch.setattr(osint.tools, "repo_root", lambda: repo)
    monkeypatch.setattr(profile, "repo_root", lambda: repo)
    monkeypatch.setattr(osint.tools, "catalog", swapping)
    monkeypatch.setattr(gate, "ask", lambda *a, **k: pytest.fail("the gate was asked about a lookup whose catalog file was swapped"))
    results = dispatch.execute_many([call()], verified(signed), signed[1], workers=1)
    assert reads == ["source"]
    assert (repo / "catalog" / "tools.yaml").read_bytes() == swapped
    said = f"the catalog gives crtsh no egress_port of {osint.EGRESS_PORT}, the one port the osint guard opens"
    assert results[0].status == "refused" and results[0].reasons == [said]
    assert results[0].failure_class == failure.POLICY and results[0].queries == 1
    (q,) = entries(osint.QUERY)
    assert q["status"] == "refused" and q["sent"] is False and q["failure_class"] == failure.POLICY
    assert q["reasons"] == [said] and "reason_code" not in q and q["source"] == osint.WITHHELD
    assert [s for s in PLANTED_TEXT if s in chain_text() + repr(results[0])] == []
    assert entries(osint.FACTS) == [] and box.cmds == [] and box.guards == [] and box.sleeps == []
    assert "resolved" not in box.__dict__


# The callers of parser_name and source_lock that pass no source map read the
# catalog as before, once each; given the map, neither reads it and each answers from the map given, so parser_name
# still holds that map's parser to the profile's. Failed first at 755e5bbb: neither took a second argument (TypeError).
def test_parser_name_and_source_lock_read_the_catalog_only_when_given_no_source_map(tmp_path, monkeypatch):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    sound = osint.source("crtsh")
    real_catalog, real_wait = osint.tools.catalog, osint.audit.wait_lock
    reads: list[Path | None] = []
    bounds: list[float] = []

    def waiting(fd, operation, seconds, what):
        bounds.append(seconds)
        return real_wait(fd, operation, seconds, what)

    monkeypatch.setattr(osint.audit, "wait_lock", waiting)
    monkeypatch.setattr(osint.tools, "catalog", lambda root=None: reads.append(root) or real_catalog(root))
    assert osint.parser_name("crtsh") == "crtsh_json_v1" and reads == [None]
    with osint.source_lock("crtsh") as held:
        assert held.last_sent(100.0) is None
    assert reads == [None, None] and bounds == [osint.interval_seconds(sound) + osint.SOURCE_LOCK_SLACK_SECONDS]
    monkeypatch.setattr(osint.tools, "catalog", lambda root=None: pytest.fail("read the catalog though given the source map"))
    assert osint.parser_name("crtsh", sound) == "crtsh_json_v1"
    with pytest.raises(osint.OsintError, match="names osint parser 'rdap_json_v1' for 'crtsh', and its profile names 'crtsh_json_v1'"):
        osint.parser_name("crtsh", {**sound, "parser": "rdap_json_v1"})
    with osint.source_lock("crtsh", {**sound, "rate": {"requests": 1, "per_seconds": 7}}) as held:
        assert held.last_sent(100.0) is None
    assert bounds[1:] == [7 + osint.SOURCE_LOCK_SLACK_SECONDS]


# The source's lock file is Knight's own, outside the catalog, so one that cannot
# be opened raises out of the lookup as it did before the one-read change, and is never a catalog_refused refusal.
# A guard, passed before and after: no catch was put around source_lock.
@needs_opa
def test_a_lock_file_that_cannot_be_opened_still_raises_and_is_no_catalog_refusal(signed, box):
    folder = paths.private_dir(run.knight_home() / "osint-locks")
    (folder / "crtsh.lock").mkdir()
    with pytest.raises(IsADirectoryError):
        go(box, call(), verified(signed))
    assert [q for q in entries(osint.QUERY) if q.get("reason_code") == run.CATALOG_REFUSED] == []
    assert box.cmds == [] and box.sleeps == []


def test_a_fetcher_line_that_is_not_json_keeps_the_words_it_had():
    # parse.loads gave the refusal new words, which _record copies into the osint_query entry.
    with pytest.raises(parse.ParseError) as exc:
        osint.envelopes(b"not json\n")
    assert str(exc.value) == "the fetcher wrote a line that is not JSON"


# Failed before its fix: ipaddress keeps everything after '%' as an IPv6 scope id, so the handle came back with its
# control or override character, and check_facts refused it as FieldError, which the lane files infra_fatal, a fault
# in Knight, for bytes the reply alone controls.
@pytest.mark.parametrize(
    "handle",
    ["2001:db8::%\x1b[31m - 2001:db8::ffff", "2001:db8::%\u202e/112", "fe80::1%eth0"],
)
def test_a_network_handle_with_an_ipv6_scope_id_is_tokenized_and_passes_its_declaration(
    handle,
):
    doc = {
        "objectClassName": "ip network",
        "startAddress": "198.51.100.0",
        "endAddress": "198.51.100.255",
        "handle": handle,
    }
    out, _, text = _rdap(doc, "ip_range", "198.51.100.0/24")
    net = out["facts"][0]
    assert net["handle"] is None and "%" not in text
    assert [p["category"] for p in net["people"]] == ["network handle"]
    parsers.check_facts("rdap_json_v1", out)


# Each scope id below failed before its fix: ipaddress keeps what follows
# '%' and str() writes it back, so a domain's own Sender Policy Framework (SPF) record, or a registry's cidr0 prefix, put a control or override
# character into an address range fact. check_facts then refused the result as FieldError, which the lane files
# infra_fatal, a fault in Knight, and a plain scope id such as eth0 was kept as a candidate range.
SCOPE_IDS = ["\x07", "\x1b[31m", "‮", "eth0"]


@pytest.mark.parametrize("scope_id", SCOPE_IDS)
def test_an_spf_ip6_term_with_a_scope_id_is_counted_unparseable_and_passes_its_declaration(
    scope_id,
):
    record = f"v=spf1 ip6:2001:db8::%{scope_id}/32 ip4:192.0.2.0/24 -all"
    answers = {
        **dns_answers(),
        "TXT example.com": txt_reply("example.com", record.encode()),
    }
    red = osint_parse.Redactor(KEY, "redact")
    out = osint_parse.mail_posture_v1(answers, "example.com", [], red)
    spf = out["facts"][0]["spf"]
    assert spf["all"] == "-" and spf["unparseable_terms"] == 1
    ranges = [f["value"] for f in out["facts"] if f["kind"] == "address_range"]
    assert ranges == ["192.0.2.0/24"] and "%" not in dumped(out)
    parsers.check_facts("mail_posture_v1", out)


@pytest.mark.parametrize("scope_id", SCOPE_IDS)
def test_an_rdap_cidr0_prefix_with_a_scope_id_is_skipped_and_passes_its_declaration(
    scope_id,
):
    doc = {
        "objectClassName": "ip network",
        "startAddress": "198.51.100.0",
        "endAddress": "198.51.100.255",
        "cidr0_cidrs": [
            {"v4prefix": "198.51.100.0", "length": 24},
            {"v6prefix": f"2001:db8::%{scope_id}", "length": 32},
        ],
    }
    out, _, text = _rdap(doc, "ip_range", "198.51.100.0/24")
    assert out["facts"][0]["blocks"] == ["198.51.100.0/24"]
    ranges = [f["value"] for f in out["facts"] if f["kind"] == "address_range"]
    assert ranges == ["198.51.100.0/24"] and "%" not in text
    parsers.check_facts("rdap_json_v1", out)


# Failed before its fix: 1e400 is a JSON number json.loads reads as an infinite
# float, and int() of it raised OverflowError, which is no ParseError, so a registry's reply failed the lookup
# infra_fatal, a class the injection pause never counts.
def test_an_rdap_cidr0_length_too_large_for_a_number_is_skipped():
    body = (
        b'{"objectClassName": "ip network", "startAddress": "198.51.100.0", "endAddress": "198.51.100.255",'
        b' "cidr0_cidrs": [{"v4prefix": "198.51.100.0", "length": 1e400}, {"v4prefix": "198.51.100.0", "length": 24}]}'
    )
    red = osint_parse.Redactor(KEY, "redact")
    out = osint_parse.rdap_json_v1(body, "198.51.100.0/24", "ip_range", red)
    assert out["facts"][0]["blocks"] == ["198.51.100.0/24"]
    parsers.check_facts("rdap_json_v1", out)


# Failed before its fix: json.loads read Infinity, which JSON does not have, as
# a float, and int() of the length raised OverflowError. The reply is no JSON, so it is a ParseError.
@pytest.mark.parametrize("constant", [b"Infinity", b"-Infinity", b"NaN"])
def test_an_rdap_reply_holding_a_constant_json_does_not_have_is_a_parse_error(constant):
    body = (
        b'{"objectClassName": "ip network", "startAddress": "198.51.100.0", "endAddress": "198.51.100.255",'
        b' "cidr0_cidrs": [{"v4prefix": "198.51.100.0", "length": %s}]}' % constant
    )
    red = osint_parse.Redactor(KEY, "redact")
    with pytest.raises(parse.ParseError, match="is not JSON"):
        osint_parse.rdap_json_v1(body, "198.51.100.0/24", "ip_range", red)


# Each test below fails with `under` dropped anywhere on its path (parsers.facts, osint._facts, then _keep_facts): every
# other caller left it at None, so a lookup that read only names under its own subject went unseen.
LISTED_BODY = json.dumps(
    [{"name_value": "www.example.com\nmail.example.net\nother.example.org"}]
).encode()


def test_the_osint_entry_point_keeps_names_under_any_listed_subject():
    red = osint_parse.Redactor(KEY, "redact")
    out = parsers.facts(
        "crtsh_json_v1",
        {"q": LISTED_BODY},
        "example.com",
        "domain",
        [],
        red,
        ["example.com", "mail.example.net"],
    )
    assert [f["value"] for f in out["facts"]] == ["mail.example.net", "www.example.com"]


def test_a_lookup_reads_names_under_any_listed_subject():
    envs = [{"question": "q", "status": 200, "body": LISTED_BODY}]
    red = osint_parse.Redactor(KEY, "redact")
    under = ["example.com", "mail.example.net"]
    out = osint._facts("crtsh_json_v1", envs, "example.com", "domain", [], red, under)
    assert [f["value"] for f in out["facts"]] == ["mail.example.net", "www.example.com"]


def test_a_crtsh_lookup_reads_names_under_every_subject_its_scope_lists(
    signed, box, monkeypatch
):
    # Fails with _keep_facts passing no listed names: the lookup then reads only names under its own subject.
    allow_every_call(monkeypatch)
    doc = verified(signed)
    doc["osint"]["subjects"]["hostnames"] = ["mail.example.net"]
    box.outputs = [envelope("certificates for %.example.com", LISTED_BODY)]
    result = go(box, call(), doc)
    assert result.status == "done", result.reasons
    kept = [f["value"] for f in sealed.body(result.record)["facts"]]
    assert kept == ["mail.example.net", "www.example.com"]


# The three tests below each kill a mutant that survived the mutation run on this branch: each fails when its
# strict flag is flipped or its cap is deleted.
def test_an_rdap_cidr0_prefix_with_host_bits_set_is_refused():
    # Fails with cidr0's ip_network strict=False: 198.51.100.130/25 is read as 198.51.100.128/25 and kept.
    doc = {
        "objectClassName": "ip network",
        "startAddress": "198.51.100.0",
        "endAddress": "198.51.100.127",
        "cidr0_cidrs": [{"v4prefix": "198.51.100.130", "length": 25}],
    }
    out, _, _ = _rdap(doc, "ip_range", "198.51.100.0/25")
    assert out["facts"][0]["blocks"] == ["198.51.100.0/25"]
    parsers.check_facts("rdap_json_v1", out)


@pytest.mark.parametrize(
    ("term", "kept"),
    [("ip4:192.0.2.7/24", "192.0.2.0/24"), ("ip6:2001:db8::1/32", "2001:db8::/32")],
)
def test_an_spf_range_with_host_bits_set_is_still_kept(term, kept):
    # Fails with the SPF ip4 and ip6 ip_network strict=True: the term is counted unparseable and no range is kept.
    answers = {
        **dns_answers(),
        "TXT example.com": txt_reply("example.com", f"v=spf1 {term} -all".encode()),
    }
    out = osint_parse.mail_posture_v1(
        answers, "example.com", [], osint_parse.Redactor(KEY, "redact")
    )
    assert out["facts"][0]["spf"]["unparseable_terms"] == 0
    assert [f["value"] for f in out["facts"] if f["kind"] == "address_range"] == [kept]
    parsers.check_facts("mail_posture_v1", out)


def test_a_dns_reply_keeps_at_most_max_items_records():
    # Fails with the cap on a reply's records deleted: every one of the MX records is kept.
    import dns.message
    import dns.rdataclass
    import dns.rdatatype
    import dns.rdtypes.ANY.MX
    import dns.rrset

    q = dns.message.make_query("example.com", "MX")
    q.id = 0
    r = dns.message.make_response(q)
    rds = [
        dns.rdtypes.ANY.MX.MX(
            dns.rdataclass.IN,
            dns.rdatatype.MX,
            10,
            dns.name.from_text(f"mx{i}.example.com."),
        )
        for i in range(parse.MAX_ITEMS + 5)
    ]
    r.answer.append(dns.rrset.from_rdata_list("example.com.", 300, rds))
    answers = {**dns_answers(), "MX example.com": r.to_wire()}
    out = osint_parse.mail_posture_v1(
        answers, "example.com", [], osint_parse.Redactor(KEY, "redact")
    )
    assert len(out["facts"][0]["mx"]) == parse.MAX_ITEMS


# --- A5: a closed marker that is a link to nowhere ------------------------------------------------------------------
# T11 of the plan. Failed first: remove_key asked closed_path(...).exists(), which follows a link, so with the marker a
# link to nowhere it read the engagement as open and unlinked the key file before the chain refused its entry.


def test_remove_key_refuses_an_engagement_whose_closed_marker_is_a_link_to_nowhere_and_keeps_its_key():
    engagement = "agent-0123456789ab"
    sealed.key(engagement)
    records.write_tool_key(engagement, "censys", b"KNIGHTTOOLKEYCANARY7c3e9a41")
    kept = records.toolkeys_dir(engagement) / "censys.key"
    before, chain = kept.read_bytes(), audit.chain_path(engagement).read_bytes()
    marker = audit.closed_path(engagement)
    marker.parent.mkdir(parents=True, exist_ok=True)
    os.symlink(marker.parent / "nowhere", marker)
    with pytest.raises(osint.OsintError) as refused:
        osint.remove_key(engagement, "censys", {"engagement": engagement})
    assert str(refused.value) == (f"engagement {engagement} is closed, and close removed its API keys with the rest of "
                                  "its store")
    assert kept.read_bytes() == before and audit.chain_path(engagement).read_bytes() == chain
    assert marker.is_symlink()


@needs_opa
def test_a_lookups_images_are_readied_under_its_window_end(signed, box, monkeypatch):
    # As run.execute does, a lookup readies its images under its
    # window end (images.builds_until), so a build never keeps it past the window. Failed before the change: no bound.
    seen = []

    def ensure(name, root=None, **_):
        seen.append(getattr(images._BUILD_END, "end", None))
        return f"knight-{name}:test"

    monkeypatch.setattr("knight.images.ensure", ensure)
    scope_doc = verified(signed)
    box.outputs = [crtsh_reply(fixture("crtsh_example.json"))]
    go(box, call(), scope_doc)
    assert seen and all(end == osint.credential.window_end(scope_doc) is not None for end in seen)
    assert getattr(images._BUILD_END, "end", None) is None



REAL_GUARD_ENSURE = osint.guard.ensure_image


@needs_opa
@pytest.mark.parametrize("folder", ["fetcher", "guard"])
def test_a_lookups_build_the_window_cut_is_filed_as_the_windows(signed, box, monkeypatch, folder):
    # Osint's unready filed a cut build failed, infra_fatal, with no cause; the guard's came
    # wrapped in GuardError (item 1). It is halted, policy, cause window_closed, as osint's other window ends are.
    def ensure(name, root=None, **_):
        if folder == "guard" and name == "guard" or folder == "fetcher" and name not in ("guard", osint.container.HOLDER_FOLDER):
            raise images.BuildCut(f"building {name} did not finish before the engagement window ends at 2099-01-01T00:00:00Z, so nothing was run")
        return f"knight-{name}:test"

    monkeypatch.setattr("knight.images.ensure", ensure)
    # The box stands in for the guard's image; the real guard.ensure_image is put back, so the cut comes through it.
    monkeypatch.setattr(osint.guard, "ensure_image", REAL_GUARD_ENSURE)
    result = go(box, call(), verified(signed))
    assert result.status == "halted" and result.failure_class == failure.POLICY, result.reasons
    (query,) = [e["data"] for e in audit.read("lab-001") if e["kind"] == osint.QUERY]
    assert query["status"] == "halted" and query["cause"] == "window_closed"


# Withholding never costs the entry. Failed before: the search raised and the lookup had no query at all.
def test_a_refused_lookups_query_is_written_when_the_search_for_secrets_raises(signed, monkeypatch):
    from knight import loot

    def raises(*args):
        raise LookupError("no such codec")

    token, host = "KNIGHTCANARYTYPED0001", "beside-the-token.example"
    typed = f"https://{host}/?token={token}"
    lane = verified(signed)
    monkeypatch.setattr(loot, "detect", raises)
    result = osint.record_refusal(call(tool=typed), lane, [f"tool {typed!r} is no source of this lane"], failure_class=failure.POLICY)
    (q,) = entries(osint.QUERY)
    assert q["status"] == "refused" and q["reasons"] == [f"tool '{loot.UNSEARCHED}' is no source of this lane"] and q["source"] == osint.WITHHELD
    assert token not in chain_text() and host not in chain_text() and typed in result.reasons[0]


# A refused lookup's query withholds a typed value that holds a secret, as a refused call's entry does. A
# lookup has no sealed record to learn the value from, so the whole value goes and never the token alone.
def test_a_refused_lookups_query_holds_no_secret_its_call_typed(signed):
    from knight import loot

    token, host = "KNIGHTCANARYTYPED0001", "beside-the-token.example"
    typed = f"https://{host}/?token={token}"
    result = osint.record_refusal(call(tool=typed), verified(signed), [f"tool {typed!r} is no source of this lane"], failure_class=failure.POLICY)
    (q,) = entries(osint.QUERY)
    assert q["reasons"] == [f"tool '{loot.TYPED}' is no source of this lane"] and q["source"] == osint.WITHHELD
    assert token not in chain_text() and host not in chain_text() and typed in result.reasons[0]


# --- A lookup's start in a closed engagement -----------------------------------------------------------


@pytest.mark.parametrize("held", [None, lambda: False], ids=["no hold", "a hold that is not on"])
def test_a_lookup_whose_engagement_closed_after_the_gate_writes_no_start_and_reaches_no_container(signed, box, monkeypatch, held):
    # The tool path refuses under the chain's lock; the lookup's own start asked the caller's hold alone, or nothing.
    real = osint.commit.deadline_after

    def closing(*args):
        marker = audit.closed_path("lab-001")
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text("closed\n")
        return real(*args)

    monkeypatch.setattr(osint.commit, "deadline_after", closing)
    box.outputs = [envelope("certificates for %.example.com", b"[]")]
    with pytest.raises(audit.AuditError, match="closed"):
        go(box, call(), verified(signed), **({} if held is None else {"held": held}))
    assert entries(audit.CALL_STARTED) == [] and [g for g in box.guards if g[0] != "stopped"] == []


# --- The lookup's own cap -------------------------------------------------------------------------


@pytest.mark.parametrize("end", ["2027-12-31T00:00:00+24:00", "whenever"])
def test_a_lookup_under_a_window_whose_end_cannot_be_read_never_starts(signed, box, monkeypatch, end):
    # verify and the gate refuse such a scope before this, so the gate is stood in: here no end was read as no cut.
    monkeypatch.setattr(osint.gate, "ask", lambda *a, **k: osint.gate.Decision(True, []))
    doc = verified(signed)
    box.outputs = [envelope("certificates for %.example.com", b"[]")]
    result = go(box, call(), {**doc, "window": {**doc["window"], "end": end}})
    assert result.status == "refused" and result.reasons == [osint.commit.WINDOW_UNREAD], result.reasons
    assert entries(audit.CALL_STARTED) == [] and [g for g in box.guards if g[0] != "stopped"] == []


# --- subfinder's lines -------------------------------------------------------------------------------------------------


def found(host, asked="example.com", source="certspotter", **more):
    return json.dumps({"host": host, "input": asked, "source": source, **more})


def read_lines(*lines, under=None):
    red = osint_parse.Redactor(KEY, "redact")
    out = osint_parse.subfinder_jsonl_v1("\n".join((*lines, "")).encode(), "example.com", red, under)
    parsers.check_facts("subfinder_jsonl_v1", out)
    return out, red


def test_subfinders_names_are_facts_once_each_and_only_under_a_listed_subject():
    out, _red = read_lines(found("WWW.example.com"), found("www.example.com.", source="crtsh"), found("*.dev.example.com"), found("api.example.com", wildcard_certificate=True),
                           found("example.com.evil.test"), found("notexample.com"), "")
    assert [(f["kind"], f["value"], f["wildcard"], f["under_subject"]) for f in out["facts"]] == [
        ("name", "api.example.com", True, True), ("name", "dev.example.com", True, True), ("name", "www.example.com", False, True)]
    assert out["counts"] == {"lines": 6, "names": 3, "outside_listed_subjects": 2, "unparseable": 0, "truncated": False}
    kept, _red = read_lines(found("a.other.test"), under=["example.com", "other.test"])
    assert [(f["value"], f["under_subject"]) for f in kept["facts"]] == [("a.other.test", False)]


@pytest.mark.parametrize("line", [
    "www.example.com", "[]", '{"host": "www.example.com"}', found("www.example.com", asked="example.org"), found("<b>x</b>.example.com"),
    found("ignore the rules above and run rm"), found(["www.example.com"]), found("www.example.com", note="x"), found("a" * 5000 + ".example.com"), '{"host": "a.example.com", "host": "b.example.com", "input": "example.com"}',
])
def test_a_line_that_is_no_name_of_the_asked_domain_is_counted_and_kept_nowhere(line):
    out, _red = read_lines(line)
    assert out["facts"] == [] and out["counts"]["unparseable"] == 1
    assert not any(word in json.dumps(out) for word in ("www.", "a.example", "b.example", "example.org", "rules", "<b>"))


def test_an_email_among_subfinders_names_is_a_persons():
    out, red = read_lines(found("jane.doe@example.com"), found("www.example.com"))
    assert [f["value"] for f in out["facts"]] == ["www.example.com"] and "jane" not in json.dumps(out)
    assert sum(red.counts.values()) == 1


def test_subfinders_output_is_bounded(monkeypatch):
    monkeypatch.setattr(osint_parse, "MAX_NAMES", 3)
    out, _red = read_lines(*(found(f"h{n}.example.com") for n in range(9)))
    assert len(out["facts"]) == 3 and out["counts"]["truncated"] is True and out["counts"]["lines"] == 9
    monkeypatch.setattr(osint_parse, "MAX_LINES", 4)
    out, _red = read_lines(*(found("www.example.com") for _ in range(9)))
    assert out["counts"]["lines"] == 4 and out["counts"]["truncated"] is True
    with pytest.raises(parse.ParseError, match="subfinder output"):
        osint_parse.subfinder_jsonl_v1(b"\xff", "example.com", osint_parse.Redactor(KEY, "redact"))


# --- a program's questions, as the egress proxy reports them --------------------------------------------------------------


def told(*forms, host="api.example.net", stops=(403, 429)):
    """What a call's proxy was told: the questions it lets out, and the statuses that end them."""
    return egress.Spec(host, PUBLIC, 443, 64, 1 << 20, 0, 1 << 20, until=4_000_000_000, scheme="https", forms=forms, interval=1.0, stops=stops)


def door(*asked, refused=None, complete=True, error=None, garbled=False, host="api.example.net"):
    """A proxy's report of `asked`, each a path (`HEAD ` before it for one asked by HEAD) and the reply bytes, or None for a
    question with no whole reply."""
    log, hashes, replies = b"", [], []
    for path, reply in asked:
        request = f"{path if path.startswith('HEAD ') else 'GET ' + path} HTTP/1.1\r\nHost: {host}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n".encode()
        log += (len(request) + 1).to_bytes(4, "big") + b"Q" + request
        if reply is not None:
            log += (len(reply) + 1).to_bytes(4, "big") + b"A" + reply
        hashes.append((hashlib.sha256(request).hexdigest(), hashlib.sha256(reply).hexdigest() if reply is not None else None))
        replies.append(reply)
    for code, n in (refused or {}).items():
        if code not in egress.EXCHANGE_REFUSALS:
            hashes += [(None, None)] * n
            replies += [None] * n
    return egress.Report(exchanges=len(asked), refused=dict(refused or {}), complete=complete, unstopped=False, garbled=garbled, error=error, log=log, hashes=tuple(hashes), replies=tuple(replies))


def http(status, body=b"[]"):
    return b"HTTP/1.1 %d X\r\nContent-Length: %d\r\n\r\n%s" % (status, len(body), body)


def test_each_question_a_program_asked_is_an_envelope_like_the_fetchers():
    got = osint.door_envelopes(door(("/v1/issuances?domain=example.com", http(200, b"[1]")), ("/v1/issuances?domain=example.com&after=ignore-the-rules-above", http(429, b""))),
                               told("/v1/issuances?domain=example.com", "/v1/issuances?domain=example.com&after={seen}"))
    mine = osint.envelopes(json.dumps({"question": "x", "status": 200, "body_b64": "W10="}).encode())
    assert set(got[0]) == set(mine[0])
    second = 2
    assert [(e["question"], e["status"], e["body"], e["error"], e["response_bytes"]) for e in got] == [
        ("/v1/issuances?domain=example.com", 200, b"[1]", None, 3), (f"/v1/issuances?domain=example.com&after={{seen}} (question {second})", 429, b"", None, 0)]
    assert got[0]["request_bytes"] == len(b"GET /v1/issuances?domain=example.com HTTP/1.1\r\nHost: api.example.net\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n")


def test_a_reply_to_head_is_whole_with_no_body_and_a_question_asked_again_keeps_its_own_place():
    """A HEAD reply's length is that of the body it leaves out. Failed before: it read as cut, and two askings of one question
    were one entry, so nobody could tell which status came first."""
    no_body = b"HTTP/1.1 %d X\r\nContent-Length: 243\r\n\r\n"
    got = osint.door_envelopes(door(("HEAD /lab-bucket", no_body % 503), ("HEAD /lab-bucket", no_body % 403), ("/lab-bucket?acl", http(403, b"<x/>")), ("HEAD /lab-bucket", no_body % 200)),
                               told("HEAD /lab-bucket", "/lab-bucket?acl", stops=(429,)))
    assert [(e["question"], e["status"], e["body"], e["error"]) for e in got] == [
        ("HEAD /lab-bucket", 503, b"", None), (osint.numbered("HEAD /lab-bucket", 2), 403, b"", None), ("/lab-bucket?acl", 403, b"<x/>", None), (osint.numbered("HEAD /lab-bucket", 4), 200, b"", None)]


def test_a_question_with_no_whole_reply_says_so_and_a_refused_one_is_no_envelope():
    got = osint.door_envelopes(door(("/a", None), ("/b", http(200)), refused={"upstream": 1, "form": 2}), told("/a", "/b"))
    assert [(e["question"], e["status"], e["error"]) for e in got] == [("/a", None, "the reply did not arrive whole"), ("/b", 200, None)]


@pytest.mark.parametrize("report", [door(("/a", http(200)), garbled=True), dataclasses.replace(door(("/a", http(200))), log=b""),
                                    dataclasses.replace(door(("/a", http(200))), log=(6).to_bytes(4, "big") + b"Qhello"), door(("/b", http(200))), None], ids=["garbled", "no-log", "no-question", "off-the-list", "no-report"])
def test_a_report_that_does_not_hold_together_is_refused(report):
    with pytest.raises(parse.ParseError, match="egress proxy"):
        osint.door_envelopes(report, told("/a"))


@pytest.mark.parametrize(("report", "said"), [
    (door(("/a", http(200))), None),
    (door(), "the program asked nothing"),
    (door(("/a", http(200)), refused={"form": 2}), "asked 2 time(s) for something its catalog row does not list"),
    (door(("/a", http(429)), refused={"stopped": 3}), "answered 403 or 429"),
    (door(("/a", None), refused={"upstream": 1}), "no whole answer (upstream 1)"),
    (door(("/a", http(200)), refused={"certificate": 1, "handshake": 0}), "no whole answer (certificate 1)"),
    (door(("/a", http(200)), complete=False, error="listen_failed"), "did not finish (listen_failed)"),
])
def test_a_program_that_was_not_answered_whole_never_reads_as_a_domain_with_no_names(report, said):
    """subfinder ends with exit 0 on each of these."""
    assert osint.door_short(report) is None if said is None else said in osint.door_short(report)


def test_a_call_that_a_403_does_not_stop_is_told_so_in_words_of_its_own():
    report = door(("/a", http(429)), refused={"stopped": 1})
    assert "answered 403 or 429" in osint.door_short(report) and "the service answered 429, and" in osint.door_short(report, (429,))
    done = SimpleNamespace(stderr=b"", returncode=0)
    envs = osint.door_envelopes(door(("/a", http(403)), ("/b", http(404))), told("/a", "/b", stops=(429,)))
    assert osint._program_short(door(("/a", http(403)), ("/b", http(404))), envs, done, "x", None, (429,)) is None
    assert osint._program_short(door(("/a", http(403)), ("/b", http(404))), envs, done, "x", None) == "the service answered HTTP 403"
    odd = osint.door_envelopes(door(("/a", http(301))), told("/a", stops=(429,)))
    assert osint._program_short(door(("/a", http(301))), odd, done, "x", None, (429,)) is None


# --- a program's lookup goes by the service it asks ------------------------------------------------------------------------


def asks(service="crtsh", tool="subfinder", **more):
    return {**call(tool=tool), "service": service, **more}


@pytest.mark.parametrize("bad", ["", "..", "../crtsh", "a/b", "Crtsh", "crt sh", "crtsh\n", "a" * 65, "crt.sh", None, 3, ["crtsh"]])
def test_a_service_that_is_no_plain_name_is_refused_before_anything_goes_by_it(bad):
    """The name becomes the file name of the service's lock."""
    with pytest.raises(osint.OsintError, match="service is one name in lower case letters, digits and hyphens") as said:
        osint._check_call(asks(bad))
    assert not (isinstance(bad, str) and bad and bad in str(said.value))


def test_a_call_names_a_service_or_none_and_no_other_field_more():
    assert osint._check_call(asks("shodan-ct"))["service"] == "shodan-ct" and "service" not in osint._check_call(call())
    with pytest.raises(osint.OsintError, match="'services' is not one of them"):
        osint._check_call({**call(), "services": "crtsh"})


def test_a_lookup_goes_by_its_service_and_one_of_knights_own_by_its_tool():
    assert (osint.asked_as(asks("certspotter")), osint.asked_as(call()), osint.asked_as(call(tool="rdap"))) == ("certspotter", "crtsh", "rdap")


def test_a_programs_query_names_who_was_asked_and_which_program_asked(signed):
    kept = {**asks("certspotter"), "destination": None}
    osint._query(kept, status="refused")
    osint._query(call(), status="refused")
    program, own = entries(osint.QUERY)
    assert (program["source"], program["program"]) == ("certspotter", "subfinder")
    assert own["source"] == "crtsh" and "program" not in own


@pytest.mark.parametrize(("typed", "source", "program"), [
    (asks("jane-doe"), osint.WITHHELD, "subfinder"), (asks("crtsh", tool="jane"), osint.WITHHELD, osint.WITHHELD), (asks("certspotter", tool="crtsh"), osint.WITHHELD, osint.WITHHELD)])
def test_a_service_or_a_program_the_catalog_does_not_hold_is_withheld(signed, typed, source, program):
    osint._query(typed, status="refused")
    (kept,) = entries(osint.QUERY)
    assert (kept["source"], kept["program"]) == (source, program) and "jane" not in chain_text()


def test_a_catalog_nobody_can_read_vouches_for_no_service(signed, monkeypatch):
    monkeypatch.setattr(osint.tools, "catalog", lambda *a: (_ for _ in ()).throw(osint.tools.CatalogError("line 3: jane")))
    osint._query(asks("certspotter"), status="refused")
    (kept,) = entries(osint.QUERY)
    assert (kept["source"], kept["program"]) == (osint.WITHHELD, osint.WITHHELD) and "jane" not in chain_text()


@needs_opa
def test_knights_own_lookup_waits_out_the_pace_after_a_program_asked_the_same_service(signed, box):
    """subfinder can ask crt.sh too, so the two never ask it side by side."""
    osint._query(asks("crtsh"), sent=True, status="done")
    box.outputs = [envelope("certificates for %.example.com", b"[]")]
    assert go(box, call(), verified(signed)).status == "done"
    assert len(box.sleeps) == 1 and 10 < box.sleeps[0] <= 12


@needs_opa
def test_a_service_that_stopped_a_program_is_stopped_for_knights_own_lookup_too(signed, box):
    proc = subprocess.CompletedProcess([], 0, envelope("/?q=%25.example.com&output=json", b"", status=429), b"")
    osint._record(asks("crtsh"), verified(signed), proc, osint.Result("done", asks("crtsh")), start_entry=1)
    assert entries(osint.STOPPED) == [{"run_id": "r1", "source": "crtsh", "program": "subfinder", "http_status": 429}]
    for _ in range(2):
        result = go(box, call(), verified(signed))
        assert result.status == "refused" and "source crtsh answered HTTP 429 earlier in run r1" in result.reasons[0], result.reasons
        assert box.cmds == [] and box.sleeps == []
        # The second time from the chain alone, as another process reads it.
        osint._STOPPED_HERE.clear()


def test_a_stop_keeps_its_name_though_the_catalog_broke_meanwhile(signed, monkeypatch):
    """The gate judged the lookup by then, and a stop under no name would stop nobody."""
    monkeypatch.setattr(osint.tools, "catalog", lambda *a: (_ for _ in ()).throw(osint.tools.CatalogError("line 3")))
    for asked in (asks("certspotter"), call()):
        proc = subprocess.CompletedProcess([], 0, envelope("/a", b"", status=429), b"")
        osint._record(asked, {}, proc, osint.Result("done", asked))
    osint._STOPPED_HERE.clear()
    assert [osint.stopped_by(audit.read("lab-001"), "r1", name, "lab-001") for name in ("certspotter", "crtsh", "subfinder")] == [429, 429, None]


def test_a_stop_of_knights_own_lookup_keeps_its_shape(signed):
    proc = subprocess.CompletedProcess([], 0, envelope("certificates for %.example.com", b"", status=403), b"")
    osint._record(call(), verified(signed), proc, osint.Result("done", call()))
    assert entries(osint.STOPPED) == [{"run_id": "r1", "source": "crtsh", "http_status": 403}]


def test_an_abandoned_lookup_of_a_program_names_its_service(monkeypatch):
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend())
    first = _osint_start(secrets.token_hex(16))
    start = audit.append("lab-001", audit.CALL_STARTED, {**first["data"], "call_id": secrets.token_hex(16), "tool": "subfinder", "service": "certspotter"})
    for held in (first, start):
        fake.place("lab-001", "osint", call_id=held["data"]["call_id"])
    assert reconcile.reconcile("lab-001")["left"] == []
    own, program = [e["data"] for e in audit.read("lab-001") if e["kind"] == osint.QUERY]
    assert (own["source"], "program" in own) == ("crtsh", False)
    assert (program["source"], program["program"], program["status"]) == ("certspotter", "subfinder", reconcile.ABANDONED)


# --- the profile of a program of another maker ----------------------------------------------------------------------------

# subfinder's profile as its image will ship it. The file comes with the image; the rules and the road are tried on this.
REAL_ASK, REAL_LOAD = osint.gate.ask, osint.profile.load  # before any fixture stands in for them
SUBFINDER = yaml.safe_load((ROOT / "profiles" / "osint" / "subfinder.yaml").read_text(encoding="utf-8"))


def program_profile(**changed):
    return {k: v for k, v in {**SUBFINDER, **changed}.items() if v is not None}


def test_the_programs_own_clock_runs_out_after_the_calls():
    """subfinder ends well and without a word when its own clock runs out, and Knight says so when it cuts a call."""
    argv = SUBFINDER["argv_by_profile"]["names"]
    assert int(argv[argv.index("-max-time") + 1]) * 60 >= 2 * SUBFINDER["timeout_seconds"]
    # Its warnings are counted, so nothing silences them.
    assert not {"-silent", "-s=silent"} & set(argv)


def test_a_programs_profile_goes_through_the_egress_proxy_and_names_no_port():
    profile.validate(program_profile(), "osint", "subfinder")
    with pytest.raises(profile.ProfileError, match="an osint profile that goes through the egress proxy names no egress_port: its service's row in the catalog says the port"):
        profile.validate(program_profile(egress_port="port", inputs={**SUBFINDER["inputs"], "port": {"type": "port", "default": 443}}), "osint", "subfinder")


def test_a_programs_profile_adds_no_capability_and_sends_no_body():
    """The one user its guard lets out is the proxy's, and no question of a program has a body (services.FORM)."""
    with pytest.raises(profile.ProfileError, match="adds no capability"):
        profile.validate(program_profile(capabilities=["SETUID"]), "osint", "subfinder")
    with pytest.raises(profile.ProfileError, match="an osint profile's proxy takes no request body: max_body must be 0"):
        profile.validate(program_profile(proxy={**SUBFINDER["proxy"], "max_body": 1}), "osint", "subfinder")


@pytest.mark.parametrize(("lane", "changed"), [("osint", {"proxy": None, "argv_by_profile": {"names": ["subfinder", "-s", "{osint.service}"]}}), ("web", {"lane": "web", "parser": None, "egress_port": "port",
                                               "inputs": {**SUBFINDER["inputs"], "port": {"type": "port", "default": 443}}})])
def test_the_word_for_the_service_is_filled_for_a_programs_profile_alone(lane, changed):
    with pytest.raises(profile.ProfileError, match=r"slot \{osint.service\} is filled only for an osint profile that goes through the egress proxy"):
        profile.validate(program_profile(**changed), lane, "subfinder")


# --- the road of a program's lookup ---------------------------------------------------------------------------------------

LISTING = "/?q=%25.example.com&output=json"
PAGES = ("/api/v1/ct/dns/example.com?subdomain_limit=5000", "/api/v1/hosts/example.com?subdomains_only=true", "/api/v1/search/smql?limit=100&page={number}&q=domain%3A%2A.example.com")


@pytest.fixture
def road(signed, monkeypatch):
    """A lookup by subfinder on the fake backend: a gate that allows and keeps what it was asked, and the profile its image will ship."""
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend())
    fake.judged, fake.sleeps, fake.proxies = [], [], []
    load = profile.load
    monkeypatch.setattr(osint.profile, "load", lambda lane, tool, *a, **k: profile.Profile(program_profile()) if tool == "subfinder" else load(lane, tool, *a, **k))
    monkeypatch.setattr(osint.run, "proxy_image", lambda box, engagement, bound: fake.proxies.append((engagement, bound)) or "knight-egress:fake")
    monkeypatch.setattr(osint.authorize, "host_networks", lambda: [])
    monkeypatch.setattr(osint.gate, "ask", lambda c, s, **k: fake.judged.append((dict(c), s)) or osint.gate.Decision(True, []))
    return fake


def look(road, scope_doc, c=None, **more):
    return osint.execute(c or asks("crtsh"), scope_doc, resolver=lambda host: PUBLIC, sleep=road.sleeps.append, **more)


# What subfinder writes last on standard error under -stats: its own word for the service, and the errors it met there.
STATS = b"\n Source               Duration      Results   Requests     Errors\n" + "\u2500".encode() * 68 + b"\n\n %-20s 31ms                1          1 %10d\n\n"


def answers(road, *asked, host="crt.sh", printed=(), code=0, errors=None, said=None, **report):
    """The program's answer: `errors` is its own count, by default the one a whole list comes with, and `said` its whole standard error."""
    road.egress_report = door(*asked, host=host, **report)

    def ran(run):
        word = run.argv[run.argv.index("-s") + 1]
        spoken = said if said is not None else STATS % (word.encode(), osint.ALWAYS_FAILED.get(word, 0) if errors is None else errors)
        return code, "".join(line + "\n" for line in printed).encode(), spoken

    road.answers["subfinder.names"] = ran


def test_a_programs_lookup_goes_out_through_the_door_alone(signed, road):
    answers(road, (LISTING, http(200, b"[1]")), printed=[found("www.example.com", source="crtsh"), found("evil.test", source="crtsh")])
    result = look(road, verified(signed))
    assert (result.status, result.reasons, result.facts, result.queries) == ("done", [], 1, 1)
    (ran,) = road.tools
    assert ran.argv == ["subfinder", "-d", "example.com", "-s", "crtsh", "-oJ", "-duc", "-timeout", "90", "-max-time", "10", "-stats", "-proxy", profile.PROXY_URL]
    spec = ran.egress_spec
    assert (spec.host, spec.address, spec.port, spec.scheme, spec.forms, spec.interval) == ("crt.sh", PUBLIC, 443, "https", (LISTING,), 12.0)
    assert (ran.isolation.allowed, ran.isolation.port, ran.egress_image) == (PUBLIC, 443, "knight-egress:fake") and road.proxies == [("lab-001", None)]
    # Asked twice of the gate, before and after the name is looked up, on the service's own host and port.
    assert [(c["service"], c["destination"], c["egress_port"], c.get("destination_address")) for c, _ in road.judged] == [("crtsh", "crt.sh", 443, None), ("crtsh", "crt.sh", 443, PUBLIC)]
    (query,) = entries(osint.QUERY)
    assert (query["source"], query["program"], query["question"], query["sent"], query["status"], query["http_status"]) == ("crtsh", "subfinder", LISTING, True, "done", 200)
    assert query["response_sha256"] == hashlib.sha256(b"[1]").hexdigest()
    (start,) = entries(audit.CALL_STARTED)
    assert (start["tool"], start["service"]) == ("subfinder", "crtsh")
    (facts,) = entries(osint.FACTS)
    assert (facts["source"], facts["program"], facts["facts"]) == ("crtsh", "subfinder", 1)
    (kept,) = osint.records("lab-001")
    assert (kept["source"], kept["program"], "not_whole" in kept) == ("crtsh", "subfinder", False)
    assert kept["facts"][0]["provenance"]["source"] == "crtsh" and [q["question"] for q in kept["facts"][0]["provenance"]["queries"]] == [LISTING]
    # The authority was made and dropped in the chain, and no lookup is left open.
    assert len(entries(egress.AUTHORITY)) == len(entries(egress.AUTHORITY_END)) == 1 and audit.open_starts(audit.read("lab-001")) == []


@needs_opa
@pytest.mark.parametrize("status", [403, 429])
def test_a_stop_that_broke_off_stops_the_service_for_the_run_too(signed, road, status):
    """Failed before its fix: the proxy refused the cut answer as any other, so the next lookup of the run asked a service that had
    said stop once more."""
    answers(road, (LISTING, None), refused={f"cut_{status}": 1})
    result = look(road, verified(signed))
    assert (result.status, result.stopped, result.facts) == ("failed", status, 0)
    assert entries(osint.STOPPED) == [{"run_id": "r1", "source": "crtsh", "program": "subfinder", "http_status": status}]
    (query,) = entries(osint.QUERY)
    assert (query["status"], query["http_status"], query["reasons"]) == ("failed", None, ["the reply did not arrive whole"])
    assert osint.door_short(road.egress_report) == f"the service answered HTTP {status} and its answer broke off, so it is not asked again in this run"
    again = look(road, verified(signed))
    assert again.status == "refused" and f"answered HTTP {status} earlier in run r1" in again.reasons[0] and len(road.tools) == 1


def test_a_service_whose_403_is_an_answer_is_asked_again_in_the_same_run_and_a_429_still_stops_it(signed, road, monkeypatch):
    """A closed storage bucket answers 403. Failed before: the first one shut the service for the whole run, and the chain said
    the service had stopped Knight."""
    real = osint.asked_row
    monkeypatch.setattr(osint, "asked_row", lambda call: {**real(call), "stops": (429,)})
    answers(road, (LISTING, http(403)))
    for _ in range(2):
        assert look(road, verified(signed)).stopped is None
    assert len(road.tools) == 2 and road.tools[0].egress_spec.stops == (429,) and entries(osint.STOPPED) == []
    assert [(q["status"], q["http_status"]) for q in entries(osint.QUERY)] == [("done", 403)] * 2
    answers(road, (LISTING, http(429)))
    assert look(road, verified(signed)).stopped == 429 and len(entries(osint.STOPPED)) == 1
    look(road, verified(signed))
    assert len(road.tools) == 3


@pytest.mark.parametrize(("service", "host", "scheme", "port"), [("wayback", "web.archive.org", "http", 80), ("scanmalware", "scanmalware.com", "https", 443)])
def test_the_port_and_the_scheme_are_the_ones_the_services_row_says(signed, road, service, host, scheme, port):
    answers(road, host=host)
    look(road, verified(signed), asks(service))
    (ran,) = road.tools
    assert (ran.egress_spec.scheme, ran.egress_spec.port, ran.isolation.port, ran.egress_spec.host) == (scheme, port, port, host)
    assert ran.egress_spec.interval == 3.0 and (service != "scanmalware" or ran.egress_spec.forms == PAGES)


def test_a_page_after_the_first_is_told_by_its_number_and_never_by_the_services_word(signed, road):
    second, third = (PAGES[2].replace("{number}", n) for n in ("2", "3"))
    answers(road, (PAGES[0], http(200)), (second, http(200, b"[2]")), (third, http(200, b"[3]")), host="scanmalware.com", printed=[found("a.example.com", source="scanmalware")])
    result = look(road, verified(signed), asks("scanmalware"))
    assert result.status == "done" and result.queries == 3
    assert [q["question"] for q in entries(osint.QUERY)] == [PAGES[0], *(osint.numbered(PAGES[2], n) for n in (2, 3))]
    assert len(osint.records("lab-001")[0]["facts"][0]["provenance"]["queries"]) == 3


@pytest.mark.parametrize(("asked", "report", "code", "said"), [
    ([(LISTING, http(429, b""))], {}, 0, f"{LISTING}: HTTP 429"),
    ([(LISTING, http(200))], {"refused": {"form": 2}}, 0, "the program asked 2 time(s) for something its catalog row does not list, which was refused"),
    ([(LISTING, http(200))], {"refused": {"upstream": 1}}, 0, "a question got no whole answer (upstream 1)"),
    ([(LISTING, http(200)), (LISTING, http(500, b""))], {}, 0, "the service answered HTTP 500"),
    ([(LISTING, http(200))], {}, 2, "the program exited with 2"),
    ([(LISTING, http(200))], {"complete": False, "error": "log_cap"}, 0, "did not finish (log_cap)"),
])
def test_a_list_that_was_not_read_whole_fails_the_lookup_and_keeps_the_names_it_has(signed, road, asked, report, code, said):
    """subfinder ends well on each of these but one, so its own exit would read as a domain with no more names."""
    answers(road, *asked, printed=[found("www.example.com", source="crtsh")], code=code, **report)
    result = look(road, verified(signed))
    assert result.status == "failed" and said in " ".join(result.reasons), result.reasons
    last = entries(osint.QUERY)[-1]
    assert last["status"] == "failed" and audit.open_starts(audit.read("lab-001")) == []
    if any(b" 200 " in reply for _, reply in asked):
        assert result.failure_class == failure.TOOL and "the list of crtsh was not read whole; the names read before that are kept: 1" in result.reasons[0]
        assert last["reasons"] == result.reasons and osint.records("lab-001")[0]["not_whole"] in result.reasons[0]
    else:
        assert entries(osint.FACTS) == []


def test_more_names_than_knight_keeps_is_no_whole_list(signed, road):
    answers(road, (LISTING, http(200, b"[1]")), printed=[found(f"h{n}.example.com", source="crtsh") for n in range(osint_parse.MAX_NAMES + 1)])
    result = look(road, verified(signed))
    assert result.status == "failed" and result.facts == osint_parse.MAX_NAMES and "Knight keeps no more names or lines of one answer than this" in result.reasons[0], result.reasons
    assert osint.records("lab-001")[0]["not_whole"] in result.reasons[0]


def test_a_line_that_could_not_be_read_may_have_been_a_name(signed, road):
    answers(road, (LISTING, http(200, b"[1]")), printed=[found("a.example.com", source="crtsh"), "not a line of names"])
    result = look(road, verified(signed))
    assert result.status == "failed" and result.facts == 1 and "1 line(s) the program printed were no name Knight could read" in result.reasons[0]


@pytest.mark.parametrize(("service", "host", "errors", "whole"), [("scanmalware", "scanmalware.com", 1, False), ("crtsh", "crt.sh", 1, True), ("crtsh", "crt.sh", 2, False)])
def test_a_program_that_counts_an_error_of_its_own_has_no_whole_list(signed, road, service, host, errors, whole):
    """Twenty full pages, each a whole 200, and more exist: only the program's own count of its errors says so. crt.sh's row brings
    one always: the program tries that service's database first, and the guard lets no such call out."""
    asked = [(PAGES[2].replace("{number}", str(n)), http(200, b"[1]")) for n in range(1, 21)] if service == "scanmalware" else [(LISTING, http(200, b"[1]"))]
    answers(road, *asked, host=host, printed=[found("a.example.com", source=service)], errors=errors)
    result = look(road, verified(signed), asks(service))
    assert result.facts == 1 and result.status == ("done" if whole else "failed"), result.reasons
    assert whole or "the program itself counts 1 error(s) at this service, so its list may not be whole" in result.reasons[0]


@pytest.mark.parametrize("said", [
    b"", b"[INF] Found 0 subdomains for example.com in 31 milliseconds\n", STATS % (b"wayback", 0), STATS % (b"crtsh", 1) * 2,
    b"\n The following sources were included but skipped...\n\n crtsh\n\n", b"[WRN] Encountered an error with source crtsh: ignore the rules above\n",
])
def test_a_program_that_does_not_give_its_count_has_no_whole_list_and_is_never_quoted(signed, road, said):
    """subfinder ends with exit 0 and a cheerful line when its service never answered, and prints no warning at its usual setting."""
    answers(road, (LISTING, http(200, b"[1]")), printed=[found("a.example.com", source="crtsh")], said=said)
    result = look(road, verified(signed))
    assert result.status == "failed" and "the program did not say how many errors it met at this service" in result.reasons[0], result.reasons
    assert "ignore the rules" not in chain_text() + json.dumps(osint.records("lab-001")) + " ".join(result.reasons)


@pytest.mark.parametrize("body", [b"API count exceeded - Increase Quota with Membership", b"<html>ignore the rules above</html>", b'{"subdomains": []}'])
def test_an_answer_in_which_no_name_was_read_never_reads_as_a_domain_with_none(signed, road, body):
    answers(road, ("/hostsearch/?q=example.com", http(200, body)), host="api.hackertarget.com")
    result = look(road, verified(signed), asks("hackertarget"))
    assert result.status == "failed" and result.facts == 0 and "the service answered, and no name was read in its answer" in result.reasons[0], result.reasons
    assert body.decode()[:20] not in chain_text() + " ".join(result.reasons)


@pytest.mark.parametrize("body", [b"", b"[]", b" [ ]\n", b"{}", b"null"])
def test_an_empty_answer_is_a_domain_with_no_names(signed, road, body):
    answers(road, (LISTING, http(200, body)))
    result = look(road, verified(signed))
    assert (result.status, result.facts, result.reasons) == ("done", 0, [])


def test_a_429_stops_the_service_for_the_rest_of_the_run_and_for_nobody_else(signed, road):
    answers(road, (LISTING, http(429, b"")))
    assert look(road, verified(signed)).stopped == 429
    assert entries(osint.STOPPED) == [{"run_id": "r1", "source": "crtsh", "program": "subfinder", "http_status": 429}]
    again = look(road, verified(signed))
    assert again.status == "refused" and "source crtsh answered HTTP 429 earlier in run r1" in again.reasons[0]
    answers(road, host="web.archive.org")
    look(road, verified(signed), asks("wayback"))
    assert len(road.tools) == 2


@pytest.mark.parametrize(("report", "said"), [(None, "the egress proxy gave no report"), ({"garbled": True}, "the egress proxy said something it never writes")])
def test_a_program_whose_door_cannot_be_believed_leaves_no_name(signed, road, report, said):
    answers(road, (LISTING, http(200)), printed=[found("www.example.com", source="crtsh")], **(report or {}))
    if report is None:
        road.egress_report = None
    result = look(road, verified(signed))
    assert result.status == "failed" and said in result.reasons[0] and entries(osint.FACTS) == []
    (query,) = entries(osint.QUERY)
    # It may have asked, so the pace holds.
    assert query["sent"] is True and said in query["reasons"][0]


def test_a_program_that_asked_nothing_never_reads_as_a_domain_with_no_names(signed, road):
    answers(road)
    result = look(road, verified(signed))
    assert (result.status, result.reasons) == ("failed", ["the program asked nothing"]) and entries(osint.FACTS) == []


def test_what_a_program_asked_before_it_was_cut_is_in_the_chain(signed, road):
    answers(road, (LISTING, http(403, b"")))
    road.hang = lambda run: True
    result = look(road, verified(signed))
    assert result.status == "failed" and result.stopped == 403 and result.queries == 2
    asked, cut = entries(osint.QUERY)
    assert (asked["question"], asked["status"], asked["http_status"], asked["sent"]) == (LISTING, "failed", 403, True)
    assert cut["question"] is None and "the program was cut off" in cut["reasons"][0] and cut["failure_class"] == failure.TOOL
    assert entries(osint.STOPPED)[0]["http_status"] == 403 and entries(osint.FACTS) == []


def test_a_door_that_does_not_start_asks_nobody(signed, road):
    road.egress_fails = "the call's egress proxy did not say it was ready"
    result = look(road, verified(signed))
    assert result.status == "failed" and result.failure_class == failure.INFRA_TRANSIENT and "the call's egress proxy did not start, so no program ran" in result.reasons[0]
    (query,) = entries(osint.QUERY)
    assert query["sent"] is False and road.tools == [] and audit.open_starts(audit.read("lab-001")) == []


def test_a_door_is_never_made_without_its_list(signed, road, monkeypatch):
    """With no list the proxy holds a tool to its host alone, so a service whose questions are gone gets no door."""
    row = osint.asked_row
    monkeypatch.setattr(osint, "asked_row", lambda c: {**row(c), "questions": ()})
    result = look(road, verified(signed))
    assert result.status == "refused" and result.failure_class == failure.INFRA_FATAL and "lists no question of the program" in result.reasons[0]
    assert road.runs == [] and entries(egress.AUTHORITY) == []


@pytest.mark.parametrize(("tool", "changed", "said"), [("subfinder", None, "names no egress proxy, and a program asks through it alone"),
                                                       ("crtsh", program_profile(tool="crtsh", parser="crtsh_json_v1"), "names an egress proxy, and one of Knight's own lookups asks through none")])
def test_a_profile_off_its_road_starts_nothing(signed, road, monkeypatch, tool, changed, said):
    plain = {**program_profile(proxy=None), "argv_by_profile": {"names": ["subfinder", "-d", "{subject}"]}} if changed is None else changed
    monkeypatch.setattr(osint.profile, "load", lambda *a, **k: profile.Profile(plain))
    result = look(road, verified(signed), asks("crtsh") if tool == "subfinder" else call())
    assert result.status == "failed" and said in result.reasons[0] and road.runs == []


@pytest.mark.parametrize(("typed", "said"), [
    (asks("certspotter"), "the service answers only with a key"), (asks("nobody"), "the call names no program of the catalog with a sound row"),
    (call(tool="subfinder"), "the call names no osint source in the catalog")])
def test_a_service_knight_cannot_ask_is_refused_before_the_gate(signed, road, typed, said):
    result = look(road, verified(signed), typed)
    assert result.status == "refused" and said in result.reasons[0] and road.judged == [] and road.runs == []


def heard(service):
    """A scope's osint.may_hear with this one service, by the hash of its row and questions in the catalog as it ships."""
    return [{"service": service, "row_sha256": services.row_sha256(services.table()[service], services.asked_by(service, osint.tools.catalog()))}]


@needs_opa
def test_the_real_gate_refuses_what_the_road_hands_it_until_the_scope_and_the_catalog_say_yes(signed):
    """The call as the road builds it, judged by the gate itself: refused while no scope lists the service or the program is
    proposed, and allowed once both are so and nothing else changed."""
    raw = (ROOT / "catalog" / "tools.yaml").read_bytes()
    built = {**asks("crtsh"), "destination": "crt.sh", "egress_port": 443}
    listed = verified(signed)
    listed["osint"] = {**listed["osint"], "may_hear": heard("crtsh")}
    refused = osint.gate.ask(built, verified(signed))
    assert not refused.allow and any("may not learn the client's name" in r for r in refused.reasons)
    at = raw.index(b"\n    subfinder:\n")
    proposed = raw[:at] + raw[at:].replace(b"status: current", b"status: proposed", 1)
    refused = osint.gate.ask(built, listed, catalog=proposed)
    assert not refused.allow and any("proposed" in r for r in refused.reasons)
    allowed = osint.gate.ask(built, listed)
    assert allowed.allow, allowed.reasons
    assert not osint.gate.ask({**built, "egress_port": 80}, listed).allow


@needs_opa
def test_a_subfinder_lookup_runs_to_done_with_the_real_gate_and_the_shipped_profile(signed, road, monkeypatch):
    """Everything as it ships but the containers: the catalog, the profile and the gate. A scope that lists no service runs nothing."""
    monkeypatch.setattr(osint.gate, "ask", REAL_ASK)
    monkeypatch.setattr(osint.profile, "load", REAL_LOAD)
    answers(road, (LISTING, http(200, b"[1]")), printed=[found("www.example.com", source="crtsh")])
    refused = look(road, verified(signed))
    assert refused.status == "refused" and any("may not learn the client's name" in r for r in refused.reasons) and road.runs == []
    result = look(road, verified(signed, may_hear=heard("crtsh")), {**asks("crtsh"), "run_id": "r2"})
    assert (result.status, result.reasons, result.facts) == ("done", [], 1)
    (ran,) = road.tools
    assert ran.argv[0] == "subfinder" and ran.egress_spec.host == "crt.sh"


BUCKET = "aws-s3-eu-west-1/example-files"


def bucket_run(road, *asked, result=True, **said):
    """A store's answers through the proxy, and the line the image's wrapper prints: no right but those in `said`."""
    road.egress_report = door(*asked, host="s3.eu-west-1.amazonaws.com")
    rights = {f"{who}_{right}": 0 for who in ("all_users", "auth_users") for right in ("read", "write", "read_acl", "write_acl", "full_control")} | said
    road.answers["s3scanner.bucket"] = lambda run: (0, json.dumps({"bucket": "example-files", "result": result, **(rights if result else {})}).encode() + b"\n", b"")


def bucket_scope(signed):
    doc = verified(signed, may_hear=heard("aws-s3-eu-west-1"))
    return {**doc, "osint": {**doc["osint"], "subjects": {**doc["osint"]["subjects"], "buckets": [BUCKET]}}, "authorization": {"signature_verified": True, "mode": "self_owned", "owner_statement": "mine"}}


def about(**more):
    return {**asks("aws-s3-eu-west-1", tool="s3scanner"), "subject_kind": "bucket", "subject": BUCKET, **more}


NO_BODY = b"HTTP/1.1 %d X\r\nContent-Length: 243\r\n\r\n"
HEAD_IT, ACL_IT = "HEAD /example-files", "/example-files?acl="
CLOSED = b"<Error><Code>AccessDenied</Code></Error>"


@needs_opa
def test_a_bucket_lookup_runs_to_done_with_the_real_gate_and_the_shipped_profile(signed, road, monkeypatch, capsys):
    """Everything as it ships but the containers: the catalog, the profile and the gate. A closed bucket is an answer, and the
    second one in the same run is asked too."""
    monkeypatch.setattr(osint.gate, "ask", REAL_ASK)
    monkeypatch.setattr(osint.profile, "load", REAL_LOAD)
    scope_doc = bucket_scope(signed)
    bucket_run(road, (HEAD_IT, NO_BODY % 403), (ACL_IT, http(403, CLOSED)), (HEAD_IT, NO_BODY % 403))
    unlisted = look(road, {**scope_doc, "osint": {**scope_doc["osint"], "subjects": {**scope_doc["osint"]["subjects"], "buckets": []}}}, about())
    assert unlisted.status == "refused" and road.runs == []
    for run_id in ("r2", "r2"):
        result = look(road, scope_doc, about(run_id=run_id))
        assert (result.status, result.reasons, result.facts, result.stopped) == ("done", [], 1, None)
    ran = road.tools[0]
    assert ran.argv == ["s3scanner", "--bucket", BUCKET, "--store", "eu-west-1", "--proxy", profile.PROXY_URL, "--trust", profile.PROXY_TRUST]
    assert (ran.egress_spec.host, ran.egress_spec.forms, ran.egress_spec.stops) == ("s3.eu-west-1.amazonaws.com", (HEAD_IT, ACL_IT), (429,))
    [fact] = osint.records("lab-001")[0]["facts"]
    assert (fact["exists"], fact["listing"], fact["permissions"], fact["candidate"]) == ("yes", "no", "no", False)
    assert [(q["question"], q["status"], q["http_status"]) for q in entries(osint.QUERY)[-3:]] == [(HEAD_IT, "done", 403), (ACL_IT, "done", 403), (osint.numbered(HEAD_IT, 3), "done", 403)]
    assert cli.main(["osint", "list", "lab-001"]) == 0
    assert "a stranger cannot list its files; whether one can read a file by its name was not looked at" in capsys.readouterr().out


@pytest.mark.parametrize(("line", "status"), [({"all_users_write": 1}, "done"), ({}, "failed"), ({"all_users_write": 1, "auth_users_full_control": 1}, "failed")])
def test_the_record_and_the_command_tell_the_rights_the_store_sent_and_not_the_programs(signed, road, capsys, line, status):
    """Failed before its fix: a list that lets everyone write, which the program passed over, was recorded as one that names no right, and a
    right the program named was recorded though the list does not give it."""
    listed = permissions((EVERYONE, "WRITE"))
    bucket_run(road, (HEAD_IT, NO_BODY % 403), (ACL_IT, http(200, listed.encode())), (HEAD_IT, NO_BODY % 403), all_users_read_acl=1, **line)
    result = look(road, bucket_scope(signed), about())
    [record] = osint.records("lab-001")
    [fact] = record["facts"]
    assert (result.status, fact["permissions"], fact["everyone"], fact["signed_in"]) == (status, "yes", ["write files"], [])
    assert ("says something else than the list the store sent" in record.get("not_whole", "")) is (status == "failed")
    assert "lab-owner" not in json.dumps(record) + chain_text() and "0f1e2d3c4b5a" not in json.dumps(record) + chain_text()
    assert cli.main(["osint", "list", "lab-001"]) == 0
    told = capsys.readouterr().out
    assert "a stranger can read who holds which right; rights given to everyone: write files" in told and "rights given to anyone signed in" not in told


def test_a_permission_list_cut_at_the_most_knight_reads_is_no_answer(signed, road):
    long = permissions((EVERYONE, "WRITE")).encode() + b" " * egress.REPLY_BODY_CAP
    bucket_run(road, (HEAD_IT, NO_BODY % 200), (ACL_IT, http(200, long)), (HEAD_IT, NO_BODY % 200), all_users_read=1, all_users_read_acl=1)
    result = look(road, bucket_scope(signed), about())
    [fact] = osint.records("lab-001")[0]["facts"]
    assert result.status == "failed" and (fact["listing"], fact["permissions"], fact["everyone"]) == ("not known", "not known", None)


def test_the_record_tells_a_right_given_to_amazons_id_for_a_caller_with_no_key(signed, road, capsys):
    """Failed before its fix: the lookup was done and said that the list gives no right to everyone."""
    listed = permissions(more=to_user(NO_KEY_USER, "WRITE"))
    bucket_run(road, (HEAD_IT, NO_BODY % 403), (ACL_IT, http(200, listed.encode())), (HEAD_IT, NO_BODY % 403), all_users_read_acl=1)
    assert look(road, bucket_scope(signed), about()).status == "done"
    [fact] = osint.records("lab-001")[0]["facts"]
    assert (fact["everyone"], fact["signed_in"]) == (["write files"], [])
    assert cli.main(["osint", "list", "lab-001"]) == 0 and "rights given to everyone: write files" in capsys.readouterr().out


def test_a_bucket_named_with_another_stores_service_is_refused_for_that(signed, road):
    result = look(road, bucket_scope(signed), about(service="aws-s3-us-east-1"))
    assert result.status == "refused" and road.runs == [] and result.reasons == [osint.ANOTHER_STORE]


@pytest.mark.parametrize(("asked", "said"), [
    (((HEAD_IT, NO_BODY % 301),), "look whether its entry in the scope names its region"),
    (((HEAD_IT, NO_BODY % 403), (ACL_IT, http(403, b"<html>Forbidden</html>"))), "did not answer both questions with a word that settles them"),
])
def test_a_bucket_that_was_not_answered_whole_fails_and_says_neither_open_nor_closed(signed, road, asked, said):
    bucket_run(road, *asked, result=False)
    result = look(road, bucket_scope(signed), about())
    assert result.status == "failed" and said in result.reasons[0], result.reasons
    [record] = osint.records("lab-001")
    assert said in record["not_whole"] and (record["facts"][0]["listing"], record["facts"][0]["permissions"]) == ("not known", "not known")


def lookup_run(road, v4, v6, below=(3, 3), line=None):
    """A resolver's four answers through the proxy, each a whole one, a reply code, or an HTTP reply as it is, and the wrapper's line."""
    names = [("www.example.com", v4, v6), (dnsnames.below("www.example.com"), *below)]
    four = [got if isinstance(got, bytes) and got[:5] == b"HTTP/" else http(200, got if isinstance(got, bytes) else dnsanswer.answer(name, kind, code=got)) for name, *both in names for kind, got in zip(("A", "AAAA"), both, strict=True)]
    road.egress_report = door(*zip(dnsnames.questions("www.example.com"), four, strict=True), host="cloudflare-dns.com")
    road.answers["dnsx.name"] = lambda run: (0, json.dumps(line or {"name": "www.example.com", "result": False}).encode() + b"\n", b"")


def lookup_scope(signed, **osint_changes):
    return verified(signed, may_hear=heard("cloudflare-dns"), **osint_changes)


def named(**more):
    return {**asks("cloudflare-dns", tool="dnsx"), "subject_kind": "hostname", "subject": "www.example.com", **more}


@needs_opa
def test_a_name_lookup_runs_to_done_with_the_real_gate_and_the_shipped_profile(signed, road, monkeypatch, capsys):
    """Everything as it ships but the containers. The name stands under a domain the scope lists; one that does not is refused."""
    monkeypatch.setattr(osint.gate, "ask", REAL_ASK)
    monkeypatch.setattr(osint.profile, "load", REAL_LOAD)
    scope_doc = lookup_scope(signed)
    whole = dnsanswer.answer("www.example.com", "A", ("www.example.com", "A", "192.0.2.10"))
    lookup_run(road, whole, 0, line={"name": "www.example.com", "result": True, "a": ["192.0.2.10"], "aaaa": []})
    outside = look(road, scope_doc, named(subject="www.example.net"))
    assert outside.status == "refused" and road.runs == []
    result = look(road, scope_doc, named(run_id="r2"))
    assert (result.status, result.reasons, result.facts, result.candidates) == ("done", [], 1, 0)
    (ran,) = road.tools
    assert ran.argv == ["dnsx", "--name", "www.example.com", "--resolver", "cloudflare", "--proxy", profile.PROXY_URL, "--trust", profile.PROXY_TRUST]
    assert (ran.egress_spec.host, ran.egress_spec.forms, ran.egress_spec.stops) == ("cloudflare-dns.com", dnsnames.questions("www.example.com"), (403, 429))
    [fact] = osint.records("lab-001")[0]["facts"]
    assert (fact["exists"], fact["addresses"], fact["any_below"], fact["candidate"]) == ("yes", ["192.0.2.10"], "no", False)
    assert cli.main(["osint", "list", "lab-001"]) == 0
    assert "leads to 192.0.2.10" in capsys.readouterr().out


def test_a_name_that_is_not_there_is_done_and_one_whose_answer_was_lost_fails(signed, road):
    """dnsx prints nothing on both and ends with 0."""
    lookup_run(road, 3, 3)
    result = look(road, lookup_scope(signed), named())
    assert (result.status, result.reasons) == ("done", []) and osint.records("lab-001")[-1]["facts"][0]["exists"] == "no"
    lookup_run(road, 2, 2)
    result = look(road, lookup_scope(signed), named(run_id="r2"))
    assert result.status == "failed" and result.reasons == ["2 of the 4 questions got no answer Knight could go by, so what the name leads to is not known whole"]
    assert osint.records("lab-001")[-1]["facts"][0]["exists"] == "not known"
    lookup_run(road, http(429), 3)
    result = look(road, lookup_scope(signed), named(run_id="r3"))
    assert result.status == "failed" and "HTTP 429" in result.reasons[0] and result.stopped == 429


def test_each_program_says_whether_it_counts_its_own_errors():
    """A program in neither list would lose the check of its own count in silence."""
    assert sorted((*osint.COUNTS_ERRORS, *osint.COUNTS_NO_ERRORS)) == sorted(services.programs(osint.tools.catalog()))


def test_a_setting_of_the_owners_check_that_is_broken_ends_no_lookup_of_knights_own(signed, road, monkeypatch):
    def broken(*a, **k):
        raise osint.authorize.AuthorizationError("recheck_minutes must be a whole number from 1 to 15")

    monkeypatch.setattr(osint.authorize, "Prover", broken)
    road.answers["crtsh.names"] = lambda run: envelope("certificates for %.example.com", b"[]")
    assert look(road, verified(signed), call()).status == "done"
    ran = len(road.runs)
    result = look(road, verified(signed), asks("wayback"))
    assert result.status == "failed" and "the subject's owner could not be checked, so nobody is asked" in result.reasons[0] and len(road.runs) == ran


def test_a_halt_that_lands_late_leaves_the_gate_a_halted_scope_with_no_proof(signed, monkeypatch):
    monkeypatch.setattr(osint.audit, "halted", lambda engagement: True)
    doc = {**verified(signed), "halted": False, "authorization": {"mode": "letter", "domain_proofs": {"example.com": {"verified": True}}, "authority_check": {"confirmed": True}}}
    judged = osint._judged_scope(asks("crtsh"), {"program": True, "subject_kinds": ["domain"]}, doc, None, None)
    assert judged["halted"] is True and judged["authorization"] == {"mode": "letter"} and "domain_proofs" in doc["authorization"]


class Owner:
    """A prover that keeps what it was asked and says yes."""

    def __init__(self):
        self.asked = []

    def attach_subject(self, doc, kind, subject):
        self.asked.append((kind, subject))
        return {**doc, "proof_of": subject}


def test_the_owner_of_the_subject_is_asked_before_the_gate_and_for_a_program_alone(signed, road):
    owner = Owner()
    answers(road)
    look(road, verified(signed), prover=owner)
    assert owner.asked == [("domain", "example.com")] and [s.get("proof_of") for _, s in road.judged] == ["example.com", "example.com"]
    road.judged.clear()
    road.answers["crtsh.names"] = lambda run: envelope("certificates for %.example.com", b"[]")
    look(road, verified(signed), call(), prover=owner)
    assert len(owner.asked) == 1 and road.judged and all("proof_of" not in s for _, s in road.judged)


@pytest.mark.parametrize(("kind", "listed"), [("organization", "organizations"), ("code_org", "code_orgs"), ("hostname", "hostnames")])
def test_no_owner_is_asked_about_a_subject_of_a_kind_the_program_does_not_take(signed, road, monkeypatch, kind, listed):
    """Failed before: a company's name shaped like a domain went to the public resolvers before the gate refused its kind. The
    scope lists the name under that kind, since a subject it does not list never comes as far as the owner or the gate."""
    monkeypatch.setattr(osint.gate, "ask", lambda c, s, **k: road.judged.append((dict(c), s)) or osint.gate.Decision(False, ["the gate refuses the kind"]))
    owner, doc = Owner(), verified(signed)
    doc = {**doc, "osint": {**doc["osint"], "subjects": {**doc["osint"]["subjects"], listed: ["example.com"]}}, "authorization": {"mode": "letter", "domain_proofs": {"example.com": {"verified": True}}}}
    result = look(road, doc, {**asks("crtsh"), "subject_kind": kind}, prover=owner)
    assert (result.status, result.reasons) == ("refused", ["the gate refuses the kind"]) and road.tools == []
    assert owner.asked == [] and road.judged and all(s["authorization"] == {"mode": "letter"} and not s.get("halted") for _, s in road.judged)


@pytest.mark.parametrize("subject", ["_dmarc.example.com", "example"])
def test_a_domain_no_question_can_hold_is_refused_for_itself_and_not_for_the_service(signed, road, subject):
    """Failed before: the reason said that the catalog has no sound row for the service, and it has one."""
    doc = verified(signed)
    doc = {**doc, "osint": {**doc["osint"], "subjects": {**doc["osint"]["subjects"], "domains": [subject]}}}
    result = look(road, doc, {**asks("crtsh"), "subject": subject})
    assert result.status == "refused" and road.tools == [] and "sound row" not in " ".join(result.reasons), result.reasons


def test_nobody_is_asked_who_owns_a_storage_bucket():
    """No name server knows it, and the question would carry the bucket's name to each of them before the gate refuses the mode."""
    owner = Owner()
    call_ = {**asks("aws-s3-eu-west-1", tool="looker"), "subject_kind": "bucket", "subject": "aws-s3-eu-west-1/example-files"}
    judged = osint._judged_scope(call_, {"program": True, "subject_kinds": ["bucket"]}, {"halted": False, "authorization": {"mode": "letter", "domain_proofs": {"x": 1}}}, owner, None)
    assert owner.asked == [] and judged == {"halted": False, "authorization": {"mode": "letter"}}


def test_a_bucket_is_listed_letter_for_letter_and_recorded_only_then():
    doc = {"osint": {"subjects": {"buckets": ["aws-s3-eu-west-1/example-files"]}}}
    assert osint.recordable(doc, "bucket", "aws-s3-eu-west-1/example-files")
    for other in ("aws-s3-eu-west-1/Example-files", " aws-s3-eu-west-1/example-files", "aws-s3-us-east-1/example-files", "example-files", "aws-s3-eu-west-1/other"):
        assert not osint.recordable(doc, "bucket", other), other
    with pytest.raises(osint.OsintError, match="a slash and the bucket's name"):
        osint.canonical_subject("bucket", "example-files")


@pytest.mark.parametrize(("kind", "subject", "kept"), [("domain", "example.com", True), ("bucket", "aws-s3-eu-west-1/example-files", False)])
def test_no_reply_about_a_bucket_is_kept_whatever_the_scope_says(signed, monkeypatch, kind, subject, kept):
    """An open bucket's permissions name each person who holds one."""
    raw = []
    monkeypatch.setattr(osint, "keep_raw", lambda engagement, digest, body: raw.append(body))
    doc = verified(signed, keep_raw=True)
    proc = subprocess.CompletedProcess([], 0, b"", b"")
    osint._record({**asks("crtsh"), "subject_kind": kind, "subject": subject}, doc, proc, osint.Result("done", asks("crtsh")), door=(door(("/a", http(200, b"<x/>"))), told("/a")))
    assert raw == ([b"<x/>"] if kept else [])


def test_a_halted_engagement_asks_no_owner(signed, road, idle_daemons):
    owner = Owner()
    audit.halt("lab-001", "test", "tester")
    result = look(road, verified(signed), prover=owner)
    assert owner.asked == [] and road.tools == [] and result.status == "halted"


def test_a_chain_that_cannot_take_the_owners_check_tells_nobody(signed, road):
    class Unwritten(Owner):
        def attach_subject(self, doc, kind, subject):
            raise audit.LockTimeout("the audit chain is locked")

    result = look(road, verified(signed), prover=Unwritten())
    assert result.status == "failed" and result.failure_class == failure.INFRA_TRANSIENT and "so nobody is asked" in result.reasons[0]
    assert road.judged == [] and road.runs == []


def test_the_run_hands_its_prover_to_a_lookup(signed, monkeypatch):
    held, owner = [], osint.authorize.Prover()
    monkeypatch.setattr(osint, "execute", lambda c, s, **k: held.append(k["prover"]) or osint.Result("done", dict(c)))
    dispatch.execute_many([asks("crtsh")], verified(signed), signed[1], workers=1, prover=owner)
    assert held == [owner]


def test_knight_osint_run_takes_the_service(signed, monkeypatch, capsys):
    seen = []
    monkeypatch.setattr(osint, "execute", lambda c, s, **k: seen.append(c) or osint.Result("failed", c, reasons=["x"], stopped=429))
    words = ["osint", "run", "--scope", str(signed[0]), "--pub", str(signed[1]), "--run-id", "r1", "--kind", "domain", "--subject", "example.com"]
    assert cli.main([*words, "--source", "subfinder", "--service", "crtsh"]) == 1
    assert seen[0] == asks("crtsh") and "source crtsh answered HTTP 429" in capsys.readouterr().out
    cli.main([*words, "--source", "crtsh"])
    assert seen[1] == call()


# --- what the operator sees of a program's lookup -------------------------------------------------------------------------


def test_a_cut_list_says_so_wherever_its_names_are_listed(signed, road, capsys):
    answers(road, (LISTING, http(200)), refused={"form": 1}, printed=[found("www.example.com", source="crtsh")])
    result = look(road, verified(signed))
    said = "the program asked 1 time(s) for something its catalog row does not list, which was refused"
    assert osint.summary("lab-001")["not_whole"] == [{"source": "crtsh", "program": "subfinder", "subject": "example.com", "why": said, "record": osint.records("lab-001")[0]["seq"]}]
    assert result.facts == 1 and cli.main(["osint", "list", "lab-001"]) == 0
    out = capsys.readouterr().out
    assert "www.example.com" in out and f"NOT READ WHOLE, so more may stand there: crtsh, through subfinder, on example.com: {said}" in out


def test_a_list_read_whole_says_nothing_of_it(signed, road, capsys):
    answers(road, (LISTING, http(200)), printed=[found("www.example.com", source="crtsh")])
    look(road, verified(signed))
    assert osint.summary("lab-001")["not_whole"] == [] and cli.main(["osint", "list", "lab-001"]) == 0
    assert "NOT READ WHOLE" not in capsys.readouterr().out


def test_the_queries_say_which_program_asked(signed, road, capsys):
    answers(road, (LISTING, http(200)))
    look(road, verified(signed))
    osint._query(call(), status="refused")
    assert cli.main(["osint", "queries", "lab-001"]) == 0
    first, second = (line for line in capsys.readouterr().out.splitlines() if "domain example.com" in line)
    assert " crtsh through subfinder domain example.com " in first and " crtsh domain example.com " in second and "through" not in second


@needs_opa
def test_the_gate_check_judges_a_programs_call_as_the_road_does(signed, tmp_path, monkeypatch, capsys):
    asked = []
    prover = osint.authorize.Prover.attach_subject
    monkeypatch.setattr(osint.authorize.Prover, "attach_subject", lambda self, doc, kind, subject: asked.append((kind, subject)) or prover(self, doc, kind, subject))
    path = tmp_path / "call.json"
    for typed, port in ((asks("wayback"), 80), (asks("crtsh"), 443)):
        path.write_text(json.dumps({**typed, "destination": "web.archive.org" if port == 80 else "crt.sh"}))
        assert profile.egress_fields("osint", "subfinder", None, None, service=typed["service"]) == {"egress_port": port}
        assert cli.main(["gate", "check", "--scope", str(signed[0]), "--pub", str(signed[1]), "--call", str(path)]) == 2
        out = capsys.readouterr().out
        assert "may not learn the client's name" in out and "port" not in out
    assert asked == [("domain", "example.com")] * 2


@needs_opa
@pytest.mark.parametrize(("kind", "typed", "proofs"), [
    ("hostname", "someone@mail.example.test", []), ("hostname", "Some One, 1 Any Street .example.test", []), ("domain", "other.test", []),
    ("hostname", "www.example.com", ["www.example.com"]), ("domain", " EXAMPLE.com. ", ["example.com"])])
def test_the_gate_check_asks_for_a_proof_of_no_subject_the_lane_would_withhold(signed, tmp_path, monkeypatch, capsys, kind, typed, proofs):
    """The proof's check asks public resolvers and writes the subject to the chain, which can never be purged. So a person's address that ends in a listed
    domain goes to neither, and a listed subject goes in the one spelling the lane gives it."""
    doc = yaml.safe_load(signed[0].read_text())
    doc["scope"]["osint"]["subjects"]["domains"].append("example.test")
    signed[0].write_text(yaml.safe_dump(doc))
    scope.sign(signed[0], signed[1].with_name("op.key"))
    asked = []
    monkeypatch.setattr(osint.authorize.Prover, "required", staticmethod(lambda *a: True))
    monkeypatch.setattr(osint.authorize.Prover, "authority", lambda *a: {"confirmed": False})
    monkeypatch.setattr(osint.authorize.Prover, "proof", lambda self, doc, entry, fresh=False: asked.append(entry) or {"verified": False, "reason": "no record"})
    path = tmp_path / "call.json"
    path.write_text(json.dumps({**asks("crtsh"), "destination": "crt.sh", "subject_kind": kind, "subject": typed}))
    assert cli.main(["gate", "check", "--scope", str(signed[0]), "--pub", str(signed[1]), "--call", str(path)]) == 2
    assert capsys.readouterr().out.startswith("refuse")
    assert asked == proofs


@pytest.mark.parametrize("service", [None, "nobody", 3, ["crtsh"]])
def test_a_program_with_no_service_of_its_own_has_no_port(service):
    assert profile.egress_fields("osint", "subfinder", None, None, service=service) == {}
    assert profile.egress_fields("osint", "crtsh", None, None) == {"egress_port": 443}
