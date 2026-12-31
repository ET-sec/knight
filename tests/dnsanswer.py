"""Answers of a public resolver, in the Domain Name System's own form, for the tests of a name lookup."""

import dns.flags
import dns.message
import dns.rrset


def answer(name: str, kind: str, *records: tuple[str, str, str], code: int = 0, cut: bool = False) -> bytes:
    """The whole answer to one question about `name`: each record is an owner, a kind and what it holds."""
    got = dns.message.make_response(dns.message.make_query(name, kind))
    got.set_rcode(code)
    if cut:
        got.flags |= dns.flags.TC
    for owner, rtype, held in records:
        got.answer.append(dns.rrset.from_text(owner + ".", 60, "IN", rtype, held))
    return got.to_wire()
