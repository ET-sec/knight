"""Knight's DNSSEC validation against the real internet, through the bundled resolvers and root trust anchors.

Opt in with KNIGHT_LIVE_DNS=1. It sends DNS over HTTPS queries to the resolvers in config/knight.toml.
"""

import os
from datetime import UTC, datetime

import dns.name
import pytest

from knight import authorize, doh

live = pytest.mark.skipif(os.environ.get("KNIGHT_LIVE_DNS") != "1", reason="set KNIGHT_LIVE_DNS=1 to query public resolvers")


def validators():
    now = datetime.now(UTC)
    anchors = doh.load_anchors(authorize.data_dir() / "root-anchors.xml", now)
    return [doh.Validator(lambda n, t, url=url: doh.ask(doh.https, url, n, t), anchors, now.timestamp()) for url in authorize.resolvers()]


@live
@pytest.mark.parametrize(("name", "dnssec"), [("ietf.org.", "validated"), ("google.com.", "unsigned")])
def test_a_real_domain_validates_or_is_proven_unsigned_through_every_resolver(name, dnssec):
    for v in validators():
        answer = v.txt(dns.name.from_text(name))
        assert answer.found and answer.dnssec == dnssec


@live
def test_a_real_missing_record_is_not_found():
    for v in validators():
        assert not v.txt(dns.name.from_text(f"_{authorize.new_token()}._knight-authorization.ietf.org.")).found
