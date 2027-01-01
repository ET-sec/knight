"""The templates of Knight's nuclei image, as containers/nuclei/templates.lock lists them, and which of them a call runs.

The rows are that file's, line for line (scripts/make_nuclei_list.py writes them here, and tests/test_nuclei_list.py holds the two
equal), so that Knight knows what the image holds without opening it: what each template says of itself, how many requests it sends
and how many redirects one of them may follow. The image's build holds each line to the template's own file
(containers/nuclei/screen/lay.go).

A run never picks by itself, since what was approved must be what runs. Knight works the pick out before the gate is asked and puts
its sum on the command line, which the approval binds; the image's wrapper works both out again from its own list and refuses a
call whose sum is another (containers/nuclei/scan.py). `picked` and `list_sum` here are the wrapper's own rule.
"""

from __future__ import annotations

import functools
import hashlib
from typing import NamedTuple

from knight import wire
from knight.nuclei_rows import ROWS

# How severe a template must call itself to run, that word and up; all runs those of no known severity too.
CHECKS = ("all", "low", "medium", "high", "critical")
# The most characters a list of ids may have, each of one byte: it goes to the image as one argument, and the wire carries no longer one. That is
# some 3,500 of the detect set's ids; a call for more asks by a word of CHECKS.
MAX_IDS = wire.MAX_ARG
# The set whose checks speak no web request: each is for the ports its template names, and a call runs those for its own port.
SERVICES = "services"


class Template(NamedTuple):
    """One line of the list."""
    path: str
    sum: str
    id: str
    severity: str
    cve: tuple[str, ...]
    cwe: tuple[str, ...]
    # The most requests it sends, and the most redirects one of them may follow.
    requests: int
    hops: int
    product: str | None
    # The names its matchers go by: which product, of the many one template knows.
    names: frozenset[str]
    # The ports a check of a service is for, or none for one that asks any; None for a web check.
    ports: tuple[int, ...] | None = None


def _many(cell: str, mark: str) -> tuple[str, ...]:
    return () if cell == "-" else tuple(cell.split(mark))


@functools.cache
def sets() -> dict[str, dict[str, Template]]:
    """Every template of each set by its id, in the list's order."""
    found: dict[str, dict[str, Template]] = {}
    for line in ROWS.splitlines():
        cells = line.split("\t")
        if cells[0] == "helper":
            continue
        name, path, sum_, id_, severity, cve, cwe, requests, hops, product, names, *ports = cells
        # A run of a template with a flow may send fewer, 1-3, and the wrapper holds one that would follow a redirect to any host to the
        # target's own, held-2: both are the wrapper's to know (scan.py).
        found.setdefault(name, {})[id_] = Template(path, sum_, id_, severity, _many(cve, ","), _many(cwe, ","),
                                                   int(requests.rpartition("-")[2]), int(hops.removeprefix("held-")),
                                                   None if product == "-" else product, frozenset(_many(names, "|")),
                                                   tuple(int(port) for port in _many(ports[0], ",")) if ports else None)
    return found


@functools.cache
def every() -> dict[str, Template]:
    """Every template by its id, whatever set holds it: one that stands in two sets has the same line in both (screen/lay.go)."""
    return {id_: one for held in sets().values() for id_, one in held.items()}


def picked(name: str, checks: str, port: int | None = None) -> dict[str, Template]:
    """The templates a call of this set runs: every one, or those that call themselves at least as severe as `checks`, or those alone whose
    ids it lists; of the services set those alone that are for the call's port, or for any. A call of that set with no port picks none, since
    nobody can say which it ran."""
    held = sets()[name]
    if by_id(checks):
        ids = checks.split(",")
        found = {id_: one for id_, one in held.items() if id_ in set(ids)}
        if name == SERVICES or len(found) != len(ids) or len(checks) > MAX_IDS:
            raise ValueError(f"checks is not one of {list(CHECKS)}, nor ids of the set's templates, each once, in {MAX_IDS} characters at most")
        return found
    if name == SERVICES:
        held = {id_: one for id_, one in held.items() if type(port) is int and (not one.ports or port in one.ports)}
    if checks == "all":
        return held
    least = CHECKS.index(checks)
    return {id_: one for id_, one in held.items() if one.severity in CHECKS and CHECKS.index(one.severity) >= least}


def by_id(checks: str) -> bool:
    """Whether a call's `checks` lists templates by their ids, joined by commas, and is no word of CHECKS. No template has such a word for its
    id (tests/test_nuclei_list.py)."""
    return checks not in CHECKS


def takes(name: str, checks: object) -> bool:
    """Whether a call of this set may name `checks`: a pick the set offers, or ids of its own templates, each once, within MAX_IDS. The services set takes no
    ids: its pick is the port's, and a plan counts any finished call of it as that port's (rules/infra_2.py)."""
    if not isinstance(checks, str):
        return False
    if not by_id(checks):
        return checks in offered(name)
    try:
        return bool(picked(name, checks))
    except ValueError:
        return False


def offered(name: str) -> tuple[str, ...]:
    """The picks of a set that hold a template: a call of an empty one would ask nothing. The services set has one, since what a severer
    pick held would depend on the port."""
    if name == SERVICES:
        return CHECKS[:1]
    return tuple(checks for checks in CHECKS if picked(name, checks))


def list_sum(templates: dict[str, Template]) -> str:
    """What names one pick: the SHA-256 over each template's id and its file's own SHA-256, in the list's order."""
    return hashlib.sha256("".join(f"{one.id} {one.sum}\n" for one in templates.values()).encode("ascii")).hexdigest()


def requests(templates: dict[str, Template]) -> int:
    """The most requests the picked templates send, without the redirects they follow."""
    return sum(one.requests for one in templates.values())
