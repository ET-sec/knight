"""What a storage service's answers say about one bucket, read from the call's egress proxy and from no word of the program's.

S3Scanner asks three questions with no key: HEAD of the bucket, GET of its permission list (`?acl=`), and HEAD again. The first
says whether a bucket of the name answers there, the second whether a stranger may read who holds which right, the last
whether a stranger may list its files. The program prints `exists` after an error too and ends with 0 on each, so none of the
three is read from what it says. It asks a question again by itself after a 5xx, so the last try of each counts. The last
question it leaves out by itself where the permission list gives anyone signed in to that cloud every right.
"""

from __future__ import annotations

import json
from typing import Any

YES, NO, NOT_KNOWN, NOT_ASKED = "yes", "no", "not known", "not asked"
# A redirect names another place, and a 400 is what a store can say of a bucket whose region is another one. Neither proves it.
ELSEWHERE = (301, 302, 307, 308, 400)
OPEN_OR_CLOSED = {200: YES, 403: NO}


def asked(envs: list[dict[str, Any]]) -> tuple[list[Any], list[Any], list[Any]]:
    """The statuses of the HEADs before the permission list was asked for, of the asks for it, and of the HEADs after them."""
    first: list[Any] = []
    rights: list[Any] = []
    last: list[Any] = []
    for env in envs:
        if not env["question"].startswith("HEAD "):
            rights.append(env["status"])
        else:
            (last if rights else first).append(env["status"])
    return first, rights, last


def judged(envs: list[dict[str, Any]]) -> dict[str, str]:
    """`exists`, `listing` and `permissions`, each yes, no or not known, and `elsewhere` when the store sent the caller on.

    `listing` is no when a stranger cannot list the files. Whether a stranger can read a file whose name it knows was not
    looked at, and nothing here says so. A HEAD with no permission list asked for after it is a second try of the first, so
    it says nothing of the files. `listing` is `not asked` when a stranger may read the permission list and no HEAD followed."""
    first, rights, last = asked(envs)
    if any(status in ELSEWHERE for status in (*first, *rights, *last)):
        return {"exists": NOT_KNOWN, "listing": NOT_KNOWN, "permissions": NOT_KNOWN, "elsewhere": YES}
    found = first[-1] if first else None
    there = found in OPEN_OR_CLOSED
    permissions = OPEN_OR_CLOSED.get(rights[-1], NOT_KNOWN) if there and rights else NOT_KNOWN
    listing = NOT_KNOWN if not there or not rights else OPEN_OR_CLOSED.get(last[-1], NOT_KNOWN) if last else NOT_ASKED if permissions == YES else NOT_KNOWN
    return {"exists": YES if there else NO if found == 404 and not rights and not last else NOT_KNOWN, "listing": listing, "permissions": permissions, "elsewhere": NO}


def short(verdict: dict[str, str], unread: bool = False) -> str | None:
    """Why the lookup does not say what it was asked, in fixed words, or None. A bucket that is not there is an answer.
    `unread` is true when the program's own line about the rights could not be read (osint_parse.s3scanner_json_v1)."""
    if verdict["elsewhere"] == YES:
        return "the store sent the caller on or could not take the question, so nothing is known of the bucket: look whether its entry in the scope names its region"
    if verdict["exists"] == NO:
        return None
    if NOT_KNOWN in (verdict["exists"], verdict["listing"], verdict["permissions"]):
        return "the store did not answer all three questions, so whether the bucket is open or closed is not known"
    if unread and verdict["permissions"] == YES:
        return "a stranger can read who holds which right, and the program gave no line Knight could read them from"
    return None


def handed(verdict: dict[str, str], printed: bytes) -> bytes:
    """What the parser reads: the verdict made here, and the one line Knight's own wrapper in the image prints."""
    return json.dumps({"verdict": verdict, "printed": printed.decode("utf-8", "replace")}, sort_keys=True).encode()


def words(fact: dict[str, Any]) -> str:
    """One bucket's fact as a line for a person, which claims no more than was asked."""
    if fact["exists"] == NO:
        return "no bucket of this name answers there"
    if fact["exists"] != YES:
        return "not known: the store did not answer for it"
    if fact["value"].startswith("gcs/"):
        # What Google answers a HEAD of a bucket with was read from its interface's description and not seen.
        listing = {YES: "it answers a stranger's look, which may mean that one can list its files", NO: "it refuses a stranger's look; whether one can read a file by its name was not looked at"}.get(fact["listing"])
    else:
        listing = {YES: "a stranger can list its files", NO: "a stranger cannot list its files; whether one can read a file by its name was not looked at"}.get(fact["listing"])
    listing = listing or f"whether a stranger can list its files is {fact['listing']}"
    rights = {YES: "a stranger can read who holds which right", NO: "a stranger cannot read who holds which right"}.get(fact["permissions"], "whether a stranger can read who holds which right is not known")
    held = [f"{who}: {', '.join(fact[key])}" for who, key in (("rights given to everyone", "everyone"), ("rights given to anyone signed in", "signed_in")) if fact[key]]
    return "; ".join([listing, rights, *held])
