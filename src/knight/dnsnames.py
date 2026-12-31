"""The questions one name lookup asks a public resolver over https, and what its answer says in words for a person.

dnsx asks a resolver in the Domain Name System's (DNS) own form, which Knight's egress proxy does not speak. Knight's wrapper in
its image (containers/dnsx/resolve.py) hears it on the loopback address and passes each question on as an https one (RFC 8484).
Every byte of those is written here, before the program starts, so the proxy lets out these four and no other: a name the
program made up would reach nobody.

Two questions are about the name, its IPv4 and its IPv6 addresses. Two are about a name below it that nobody has set up. When
that one does not answer, the first answer is the name's own: a catch-all above a name answers for the names below it too, as long
as nobody set the name up (RFC 4592). When it does answer, either there is a catch-all below the name, or nobody set the name
up and one above it answers for both, and Knight cannot tell which. It stands below the name and not beside it, since a name
beside it could be somebody else's.
"""

from __future__ import annotations

import base64
import hashlib
import struct
from typing import Any

# services.py imports this module for the repository check, so nothing beyond the standard library is imported here.

PATH = "/dns-query?dns="
KINDS = {"a": 1, "aaaa": 28}
# The questions as a catalog entry writes them, in the order questions() gives them.
FORMS = [f"{PATH}{{a}}", f"{PATH}{{aaaa}}", f"{PATH}{{below_a}}", f"{PATH}{{below_aaaa}}"]
LONGEST = 253
# An option that asks the resolver to pass none of the asker's address on to the name's own servers (RFC 7871, 7.1.2).
NO_SUBNET = struct.pack("!HHHBB", 8, 4, 1, 0, 0)
YES, NO, NOT_KNOWN, NO_ADDRESS, ANY = "yes", "no", "not known", "no address", "any name answers"


def below(name: str) -> str:
    """The name below `name` that nobody has set up: the same one each time, so the call's list can be written beforehand."""
    return f"knight-{hashlib.sha256(name.encode('ascii')).hexdigest()[:16]}.{name}"


def message(name: str, kind: str) -> str:
    """One DNS question as RFC 8484 puts it into a path: number 0, recursion wanted, base64 for addresses without its padding."""
    labels = b"".join(bytes([len(label)]) + label for label in name.encode("ascii").split(b"."))
    wire = struct.pack("!6H", 0, 0x0100, 1, 0, 0, 1) + labels + b"\0" + struct.pack("!HH", KINDS[kind], 1) + b"\0" + struct.pack("!HHIH", 41, 4096, 0, len(NO_SUBNET)) + NO_SUBNET
    return base64.urlsafe_b64encode(wire).rstrip(b"=").decode("ascii")


def questions(name: str) -> tuple[str, ...]:
    """The four questions of a lookup of `name`. ValueError when no name fits below it."""
    if len(below(name)) > LONGEST:
        raise ValueError("no name fits below that one")
    return tuple(f"{PATH}{message(asked, kind)}" for asked in (name, below(name)) for kind in KINDS)


def handed(name: str, envs: list[dict[str, Any]], printed: bytes) -> dict[str, Any]:
    """What the parser reads: the whole answer to each question as the egress proxy saw it, or None, and the wrapper's line."""
    answers: list[str | None] = []
    for form in questions(name):
        whole = [env["body"] for env in envs if env["question"].partition(" (question ")[0] == form and env["status"] == 200 and not env["error"] and env["body"] is not None]
        answers.append(whole[-1].hex() if whole else None)
    return {"answers": answers, "printed": printed.decode("utf-8", "replace")}


def short(counts: dict[str, Any]) -> str | None:
    """Why the lookup does not say all it was asked, in fixed words, or None. A name that is not there is an answer."""
    if counts["unanswered"]:
        return f"{counts['unanswered']} of the 4 questions got no answer Knight could go by, so what the name leads to is not known whole"
    if counts["unparseable"]:
        return "the program's own line is missing or says something else than the resolver's answers, which are kept"
    return None


def words(fact: dict[str, Any]) -> str:
    """One name's fact as a line for a person."""
    if fact["exists"] == NO:
        return "no such name today"
    if fact["exists"] == NO_ADDRESS:
        return "no address stands there today; whether the name is there with other records was not asked"
    if fact["exists"] not in (YES, ANY):
        got = ", ".join([*fact["aliases"], *fact["addresses"]])
        return "not known: the resolver's answers do not settle it" + (f"; it answers with {got}, and whether that is the name's own or a catch-all's is not known" if got else "")
    where = f"leads to {', '.join(fact['addresses'])}" if fact["addresses"] else "is there and leads to no address" if fact["leads"] == NO else "is there, and whether it leads to an address is not known"
    through = f" through {', '.join(fact['aliases'])}" if fact["aliases"] else ""
    if fact["exists"] == ANY:
        return f"answers with {', '.join(fact['addresses']) or 'no address'}{through}, and so does every name below it: whether anyone set this name up is not known"
    return where + through
