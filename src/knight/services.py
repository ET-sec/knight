"""The outside services a program of another maker may ask, and who may learn the client's name.

A program such as a subdomain finder can ask dozens of services about one name. Each service is a row of the program's own entry
in catalog/tools.yaml (`osint.services`): who runs it, its hosts, whether it is asked in clear text, what it hears, and what its terms say. The signed
scope lists the ones that may hear the client's name (`osint.may_hear`), each with one SHA-256 of its row and of what every program
asks it, as the signer read them (row_sha256). The gate (policy/gate.rego, osint_service_ok) lets a program's call go to one listed
service and refuses one whose row or questions changed since. Missing or empty lets no program ask anybody. Knight's own lookups are listed apart, under `osint.sources`.

The rows stand in the program's own entry, since the gate reads the signed scope and the catalog's tools and nothing else. A
service two programs can ask stands in both, the same row letter for letter (`problems`), so one entry of a scope lets both ask it.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from knight import dnsnames

# The repository checker imports this module for `problems`, so nothing beyond the standard library is imported here.

KEYS = frozenset({"run_by", "hosts", "port", "clear_text", "hears", "key", "rate", "terms", "terms_seen", "listed", "why"})
# The one field a row may leave out: the statuses that stop the service for the run, [429] for one whose 403 is an answer. A
# row without it is stopped by a 403 too.
STOPS = "stops"
MAY, NEVER = "may", "never"
TERMS = ("allowed", "forbidden", "not_read")
KEY_WORDS = ("none", "optional", "required")
ENTRY = {"service", "row_sha256"}
# A host as the row writes it: lower case labels, two at least, the last of letters, so no address passes for one.
HOST = re.compile(r"([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]")
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
DAY = re.compile(r"20[0-9]{2}-[01][0-9]-[0-3][0-9]")
# The text of a row stands on the signing screen, whose parts a semicolon and a space divide, and is hashed by the gate in
# Rego and here in Python: printable ASCII without the three signs OPA's json.marshal writes as escapes.
# The place of the domain in a program's question, the longest domain, and the proxy's own shape of a question: egress.FORM,
# FORMS_MAX and FORM_MAX, written out here, since the repository check imports this module with the standard library alone.
DOMAIN = "{domain}"
LONGEST = "a" * 253
# The place of a storage bucket's name, for a program that asks about buckets, and a name as the gate reads it (gate.rego
# bucket_name): no dot, which no certificate of a store covers, and none of the forms that lead to something else than a bucket.
BUCKET = "{bucket}"
# The first parts of a path at Google's host that are its other interfaces, so no bucket is asked for under one of them.
GOOGLE, GOOGLE_PATHS = "gcs", frozenset({"batch", "download", "resumable", "storage", "upload"})
BUCKET_NAME = re.compile(r"(?!xn--)(?!.*(?:-s3alias|--ol-s3|--x-s3|--table-s3)\Z)[a-z0-9][a-z0-9-]{1,61}[a-z0-9]")
FORM = re.compile(r"(?:HEAD )?/[!-\"$-z|~]*(?:\{(?:number|seen)\}[!-\"$-z|~]*)?")
FORMS_MAX = 8
FORM_MAX = 1024
# The public resolvers a program may ask under a name of their own though a lookup of Knight's own asks them too (_own_hosts).
RESOLVERS = frozenset({"cloudflare-dns.com", "dns.google"})
# What a row's run_by says when nobody knows.
NOT_KNOWN = "not known"
TEXT = re.compile(r"(?!.*;( |$))[ -%'-;=?-~]{1,300}")


# What the open words of a name lookup's questions stand for (dnsnames.questions fills them), for whoever reads them.
LOOKUP_WORDS = "  there {a} and {aaaa} ask for the name's IPv4 and IPv6 addresses, {below_a} and {below_aaaa} for those of a made up name below it"


class ServiceError(Exception):
    """The programs' services cannot be read."""


def _written(row: Any) -> str:
    """The row as text, so that 443 and 443.0, which Python calls equal and the gate hashes apart, are two rows."""
    return json.dumps(row, sort_keys=True, default=str)


def programs(known: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """The osint map of each program of another maker among the catalog's tools `known`."""
    return {name: t["osint"] for name, t in sorted(known.items()) if isinstance(t, dict) and isinstance(t.get("osint"), dict) and "program" in t["osint"]}


def table(root: Path | None = None) -> dict[str, dict[str, Any]]:
    """Each outside service a program can ask, by its name, with its row. ServiceError when two programs hold another row for
    one, since nobody could say then which of them a signer read."""
    from knight import tools

    rows: dict[str, dict[str, Any]] = {}
    for program, lane in programs(tools.catalog(root)).items():
        held = lane.get("services")
        if not isinstance(held, dict) or not all(isinstance(row, dict) for row in held.values()):
            raise ServiceError(f"catalog: {program} osint services must map each service's name to its row")
        for name, row in held.items():
            if _written(rows.setdefault(name, row)) != _written(row):
                raise ServiceError(f"catalog: {program} holds another row for service {name} than another program does")
    return rows


def asked_by(service: str, known: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """What each program among the catalog's tools `known` asks `service`: its own word for it, its questions and the kinds of
    subject it asks about, by the program's name. The gate works out the same (gate.rego service_asked)."""
    return {name: {"asks": (lane.get("asks") or {}).get(service), "forms": (lane.get("forms") or {}).get(service), "subject_kinds": lane.get("subject_kinds")}
            for name, lane in programs(known).items() if service in (lane.get("services") or {})}


def row_sha256(row: dict[str, Any], asked: dict[str, dict[str, Any]]) -> str:
    """The hash a scope's entry holds: of the service's row and of what every program asks it (asked_by), so a new question to a
    service is read and signed for like a new host. The gate works out the same number, crypto.sha256(json.marshal(...)):
    sorted keys, no spaces, and the three signs OPA writes as escapes, which stand inside texts alone."""
    text = json.dumps({"asked_by": asked, "row": row}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e").encode()).hexdigest()


def problems(known: dict[str, Any]) -> list[str]:
    """What is wrong with the programs' services among the catalog's tools `known`, a line each."""
    out: list[str] = []
    first: dict[str, tuple[str, str]] = {}
    hosts: dict[str, str] = {}
    own = _own_hosts(known)
    for program, lane in programs(known).items():
        held, asks = lane.get("services"), lane.get("asks")
        if not isinstance(held, dict) or not held or not all(isinstance(name, str) and isinstance(row, dict) for name, row in held.items()):
            out.append(f"catalog: {program} osint services must map each service's name to its row")
            continue
        if not isinstance(asks, dict) or set(asks) != set(held) or not all(isinstance(word, str) and NAME.fullmatch(word) for word in asks.values()) or len(set(asks.values())) != len(asks):
            out.append(f"catalog: {program} osint asks must give the program's own word for each service of its services, each word once, and for no other")
        looks_up = lane.get("subject_kinds") == ["hostname"]
        place, longest = (BUCKET, "a" * 63) if lane.get("subject_kinds") == ["bucket"] else (DOMAIN, LONGEST)
        if looks_up and not (isinstance(lane.get("forms"), dict) and set(lane["forms"]) == {name for name, row in held.items() if row.get("listed") == MAY} and all(f == dnsnames.FORMS for f in lane["forms"].values())):
            out.append(f"catalog: {program} osint forms must give each resolver a scope may list, and no other, the four questions of a name lookup (src/knight/dnsnames.py FORMS)")
        if not looks_up and not _forms_ok(lane.get("forms"), {name for name, row in held.items() if row.get("listed") == MAY}, place, longest):
            out.append(f"catalog: {program} osint forms must give each service a scope may list, and no other, 1 to {FORMS_MAX} questions: a path with {place} once and at most one word left open")
        for name, row in sorted(held.items()):
            at = f"catalog: {program} service {name}"
            written = _written(row)
            earlier, before = first.setdefault(name, (program, written))
            if written != before:
                out.append(f"{at} is another row than {earlier} holds for it: a service two programs can ask is one row, the same letter for letter in both")
            if not NAME.fullmatch(name):
                out.append(f"{at} must be named in lower case letters, digits and hyphens")
            elif set(row) - {STOPS} != KEYS:
                out.append(f"{at} fields: a row holds {', '.join(sorted(KEYS))}, {STOPS} where a 403 is an answer, and nothing else")
            else:
                out += [f"{at} {said}" for said in _row_problems(row)]
                if STOPS in row and lane.get("subject_kinds") != ["bucket"]:
                    # Read as an answer (osint.answers_of), a 403 or a 500 would close a lookup of names as done.
                    out.append(f"{at} {STOPS} is for a program that asks about buckets alone, whose 403 is an answer")
                for host in row["hosts"] if isinstance(row["hosts"], list) else []:
                    if isinstance(host, str) and hosts.setdefault(host, name) != name:
                        out.append(f"{at} names host {host}, which service {hosts[host]} names too")
                    if isinstance(host, str) and own.get(host.lower(), name) != name:
                        out.append(f"{at} names host {host}, which Knight's own lookup {own[host.lower()]} asks: the lock, the pace and the stop go by the name, so both must bear that one")
    return out


def _own_hosts(known: dict[str, Any]) -> dict[str, str]:
    """Each host one of Knight's own lookups asks (its osint endpoints), with that lookup's name. No two of them name one.
    A resolver of RESOLVERS is left out: it takes far more questions from one address than two lookups side by side ask, so a
    program may ask one under a name that says who runs it, with a lock, a pace and a stop of its own: a 429 to the one does not stop the other."""
    out: dict[str, str] = {}
    for tool, row in known.items():
        lane = row.get("osint") if isinstance(row, dict) else None
        ends = lane.get("endpoints") if isinstance(lane, dict) and lane.get("program") is not True else None
        out |= {host.lower(): tool for host in (ends if isinstance(ends, list) else []) if isinstance(host, str) and host.lower() not in RESOLVERS}
    return out


# The two looks at a bucket. A GET of its own path would be the list of its files, so no other question stands beside them.
BUCKET_FORMS = [f"HEAD /{BUCKET}", f"/{BUCKET}?acl="]


def _forms_ok(forms: Any, listed: set[str], place: str, longest: str) -> bool:
    if place == BUCKET and isinstance(forms, dict) and any(held != BUCKET_FORMS for held in forms.values()):
        return False
    return isinstance(forms, dict) and set(forms) == listed and all(
        isinstance(held, list) and 1 <= len(held) <= FORMS_MAX and all(isinstance(f, str) and f.count(place) == 1 and FORM.fullmatch(f.replace(place, longest)) is not None and len(f.replace(place, longest)) <= FORM_MAX
                                                                       for f in held) and len(set(held)) == len(held) for held in forms.values())


def bucket_of(subject: str) -> tuple[str, str] | None:
    """The service and the bucket's name of a bucket as a scope lists it, `aws-s3-eu-west-1/example-files`, or None."""
    service, _, name = subject.partition("/")
    return (service, name) if NAME.fullmatch(service) and BUCKET_NAME.fullmatch(name) else None


def questions(program: str, service: str, subject: str, root: Path | None = None, known: dict[str, Any] | None = None) -> tuple[str, ...]:
    """Every question `program` may ask `service` about `subject`, a domain, a host name or a bucket of that service, as the proxy
    takes them (egress.Spec forms). `known` is the catalog's tools when the caller has read them, so a lookup goes by one read of the catalog."""
    from knight import tools

    bucket = bucket_of(subject)
    if bucket is not None and bucket[0] != service:
        raise ServiceError("that bucket is another service's")
    if bucket is not None and bucket[0] == GOOGLE and bucket[1] in GOOGLE_PATHS:
        raise ServiceError("that name is a path of Google's other interfaces there, so its answer would be no bucket's")
    place, word = (BUCKET, bucket[1]) if bucket is not None else (DOMAIN, subject)
    if bucket is None and (len(subject) > len(LONGEST) or HOST.fullmatch(subject) is None):
        raise ServiceError("that is no domain a question can hold, and no bucket")
    held = programs(tools.catalog(root) if known is None else known).get(program, {}).get("forms", {}).get(service)
    if held == dnsnames.FORMS and bucket is None:
        try:
            return dnsnames.questions(subject)
        except ValueError as exc:
            raise ServiceError(str(exc)) from exc
    if not isinstance(held, list) or not all(isinstance(f, str) and place in f for f in held) or not held:
        raise ServiceError(f"the catalog holds no question of {program} to service {service}")
    return tuple(f.replace(place, word) for f in held)


def _row_problems(row: dict[str, Any]) -> list[str]:
    out: list[str] = []

    def text(field: str) -> bool:
        return isinstance(row[field], str) and TEXT.fullmatch(row[field]) is not None

    hosts, port, clear = row["hosts"], row["port"], row["clear_text"]
    if not isinstance(hosts, list) or not hosts or not all(isinstance(h, str) and HOST.fullmatch(h) for h in hosts) or len(set(hosts)) != len(hosts):
        out.append("hosts must be host names in lower case, one at least and each once")
    if type(port) is not int or port not in (443, 80) or not isinstance(clear, bool):
        out.append("port must be 443, or 80 for a service asked in clear text, and clear_text true or false")
    elif (port == 80) is not clear:
        out.append(f"port {port} goes with clear_text: {'true' if port == 80 else 'false'}")
    for field in ("run_by", "hears"):
        if not text(field):
            out.append(f"{field} must be one line of plain text without <, > or &, or a semicolon before a space or at its end")
    if row["key"] not in KEY_WORDS:
        out.append(f"key must be one of {', '.join(KEY_WORDS)}")
    rate = row["rate"]
    if not isinstance(rate, dict) or set(rate) != {"requests", "per_seconds"} or not all(type(v) is int and v >= 1 for v in rate.values()):
        out.append("rate must be {requests, per_seconds}, whole numbers of at least 1")
    if row["terms"] not in TERMS:
        out.append(f"terms must be one of {', '.join(TERMS)}")
    elif row["terms"] == "not_read" and row["terms_seen"] != "":
        out.append("terms_seen must be empty while nobody has read the terms")
    elif row["terms"] != "not_read" and not (isinstance(row["terms_seen"], str) and DAY.fullmatch(row["terms_seen"])):
        out.append("terms_seen must be the day the terms were read")
    if _written(row.get(STOPS, [429])) != "[429]":
        out.append(f"{STOPS} must be [429], or left out for a service a 403 stops too")
    if row["listed"] not in (MAY, NEVER):
        out.append(f"listed must be {MAY} or {NEVER}")
    elif row["listed"] == NEVER and not text("why"):
        out.append("why must say why no scope may list it")
    elif row["listed"] == MAY and row["why"] != "":
        out.append("why must be empty for a service a scope may list")
    return out


def _entries(scope: dict[str, Any]) -> Any:
    lane = scope.get("osint")
    return lane.get("may_hear", []) if isinstance(lane, dict) else []


def may_hear_problem(scope: dict[str, Any], root: Path | None = None) -> str | None:
    """Why the scope's osint.may_hear is refused at signing, or None: every entry names a row a scope may list, once, by the
    hash of the row and its questions as they stand. The refusal of a hash sends the signer to the row and does not hand the right one over."""
    from knight import tools
    from knight.passkey import quoted

    listed = _entries(scope)
    if not isinstance(listed, list):
        return "osint.may_hear is a list, one entry for each service a program may ask"
    if not listed:
        return None
    try:
        rows, known = table(root), tools.catalog(root)
    except (OSError, ValueError, TypeError, ServiceError) as exc:
        return f"osint.may_hear cannot be held to the catalog's services, which cannot be read: {exc}"
    seen: set[str] = set()
    for entry in listed:
        if not isinstance(entry, dict) or set(entry) != ENTRY or not all(isinstance(v, str) for v in entry.values()):
            return "osint.may_hear: an entry holds service and row_sha256 and nothing else, each a text"
        name = entry["service"]
        row, shown = rows.get(name), quoted(name)
        if row is None:
            return f"osint.may_hear names {shown}, which is no service a program of the catalog can ask (knight osint services lists them)"
        if name in seen:
            return f"osint.may_hear names {shown} twice"
        seen.add(name)
        if services_unsound(row):
            # The gate asks for the hash, the listing and the port, never for the texts, so such a row must not be signed.
            return f"osint.may_hear names {shown}, whose row in the catalog is out of form, so nobody can read who hears the name"
        if row.get("listed") != MAY:
            return f"osint.may_hear names {shown}, which no scope may list: {row.get('why')}"
        if entry["row_sha256"] != row_sha256(row, asked_by(name, known)):
            return f"osint.may_hear holds another hash for {shown} than its row and its questions have now: read the row with knight osint services {name}, then write its row_sha256 there"
    return None


def _terms(row: dict[str, Any]) -> str:
    if row["terms"] == "allowed":
        return f"its terms, read {row['terms_seen']}, allow it"
    if row["terms"] == "forbidden":
        return f"ITS TERMS, read {row['terms_seen']}, FORBID SUCH USE"
    return "NOBODY HAS READ ITS TERMS"


def described(row: dict[str, Any]) -> str:
    """One row in the words of the signing screen."""
    way = "IN CLEAR TEXT" if row["clear_text"] else "over https"
    key = {"none": "", "optional": ", with your key if you give one", "required": ", with your key"}[row["key"]]
    who = "NOBODY KNOWS WHO RUNS IT" if row["run_by"] == NOT_KNOWN else f"run by {row['run_by']}"
    return f"{who}, at {' and '.join(row['hosts'])} {way}: it hears {row['hears']}{key} ({_terms(row)})"


def summary_parts(scope: dict[str, Any], root: Path | None = None) -> list[str]:
    """What the signing screen says of who may learn the client's name: a part for each service a program may ask, or that there is
    none, then who hears it beside the programs."""
    from knight import tools
    from knight.passkey import quoted

    lane = scope.get("osint")
    if not isinstance(lane, dict):
        return []
    listed = _entries(scope)
    try:
        rows, known = table(root), tools.catalog(root)
    except (OSError, ValueError, TypeError, ServiceError):
        rows, known = {}, {}
    parts: list[str] = []
    for entry in listed if isinstance(listed, list) else [listed]:
        name = entry.get("service") if isinstance(entry, dict) else entry
        row = rows.get(name) if isinstance(name, str) else None
        if row is not None and services_unsound(row):
            parts.append(f"a program may ask {quoted(str(name))}, whose row in the catalog is out of form, so no scope that lists it can be signed")
        elif row is None:
            parts.append(f"a program may ask {quoted(str(name))}, which no program of this Knight can ask, so the gate refuses it")
        elif row["listed"] != MAY:
            parts.append(f"a program may ask {quoted(str(name))}, which no scope may list, so the gate refuses it: {row['why']}")
        elif not isinstance(entry, dict) or entry.get("row_sha256") != row_sha256(row, asked := asked_by(str(name), known)):
            # Printed of a scope nobody signed too (knight authorize record), so the words of a row stand beside its own hash alone.
            parts.append(f"a program may ask {quoted(str(name))}, by the hash of another row or other questions than this Knight holds for it, so the gate refuses it")
        else:
            count = sum(len(held["forms"] or []) for held in asked.values())
            shown = f", and is asked {count} form{'s' if count > 1 else ''} of question, which knight osint services {name} shows word for word" if count else ""
            parts.append(f"a program may ask {quoted(str(name))}, {described(row)}{shown}")
    sources = lane.get("sources")
    own = ", ".join(quoted(str(s)) for s in sources) if isinstance(sources, list) and sources else "nobody"
    return [*(parts or ["no program may ask any outside service"]),
            f"beside the programs, Knight's own lookups ask {own}, and every target name off the lab goes to the resolvers knight.toml names"]


def services_unsound(row: dict[str, Any]) -> bool:
    """Whether the row could not be put into words: it lacks a field, or a text of it could pass for a part of the summary."""
    return set(row) - {STOPS} != KEYS or bool(_row_problems(row))


def lines(name: str | None = None, root: Path | None = None) -> list[str]:
    """What knight osint services prints: each row in the signing screen's words, what each program asks there, word for word, and
    the hash over both that a scope's entry holds."""
    from knight import tools
    from knight.passkey import quoted

    out: list[str] = []
    known = tools.catalog(root)
    for service, row in sorted(table(root).items()):
        if name is not None and service != name:
            continue
        if services_unsound(row):
            raise ServiceError(f"the row of service {service} in the catalog is out of form: {'; '.join(_row_problems(row)) if set(row) - {STOPS} == KEYS else 'its fields are not those of a row'}")
        if row["listed"] != MAY:
            out.append(f"{service}: never: {row['why']}")
            continue
        asked = asked_by(service, known)
        out += [f"{service}: {described(row)}", f"  asked by {', '.join(asked)}, at most {row['rate']['requests']} times in {row['rate']['per_seconds']} seconds",
                *(f"  {program} calls it {quoted(str(held['asks']))} and asks about: {', '.join(held['subject_kinds'] or [])}" for program, held in asked.items()),
                *(f"  {program} asks: {quoted(form)}" for program, held in asked.items() for form in held["forms"] or []),
                *([LOOKUP_WORDS] if any(held["forms"] == dnsnames.FORMS for held in asked.values()) else []),
                f"  row_sha256: {row_sha256(row, asked)}"]
    if not out:
        raise ServiceError(f"{quoted(name or '')} is no service a program of the catalog can ask; knight osint services lists them all")
    return out
