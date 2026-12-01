"""The scout judge: whether a second agent probe reproduces an exposed agent platform finding.

A scout lane finding comes from the agent probe's fingerprint profile when
parse.agent_platform_v1 named a platform of parse.AGENT_PLATFORMS at an origin
and its record says auth_required no (findings.candidate_scout). The verifier
makes one more agent-probe fingerprint call of the same origin, and the parser
makes the second probe's platform records. `judge(finding, platforms)` reads
the record of the finding's platform among them, as the platform's criteria
row says: the platform id, its auth value, and its version when both calls
read one. It returns a Verdict:

- `reproduced` when the second probe names the finding's platform with
  auth_required no, and the same version when both calls read one;
- `not_reproduced` when it ran, its output was parsed, and it names another
  platform but no record of the finding's, or names the finding's with
  auth_required yes, whatever version it reads;
- `inconclusive` when it did not run or its output was refused (None), when it
  names no platform at all, when its records are out of shape, when it names
  the platform more than once, or when it names the platform with
  auth_required no and both calls read a version and the two differ. None of
  these is ever a not_reproduced.

The probe prints status 0 for a send that failed, and the parser names a
platform only from a 2xx deciding line, so a probe that got no reply names no
platform. An empty list cannot tell a platform that went away from a network
fault, and a fault must not drop a finding, so the judge does not decide on it.
A probe that names another platform got a reply at the origin, and the judge
takes the finding's platform as gone from it. A failed send to one of the
finding's own paths reads the same way, since the parser's records keep no
status for each path; telling the two apart needs that status in the record.

The judge reads the auth value before the version, as plan Decision 10 has
it: a platform whose fingerprint paths now ask for credentials no longer reads
as it did, whatever version it reads, and an upgrade that turns credentials on
is the usual fix. A version that changed under a platform whose fingerprint
paths still ask for no credentials says it was upgraded or replaced in between,
so the two calls may not have seen the same deployment, and the judge does not decide on
it.

The judge is pure: no I/O but the table read on first use, no clock, no
model, no network, and it makes no call. It reads the platform id, the
version text the parser already held to digits and dots of at most
parse.AGENT_VERSION characters, and the closed auth value. The version is the
one byte the platform wrote that it reads, and its reason holds fixed words.

The rows live in catalog/verification.yaml under `scout`, one for each
platform of parse.AGENT_PLATFORMS, each the same rule. `table()` loads and
checks them on first use, never at import, and its hash covers the scout part
and the table's version alone, as mcp.table() covers the mcp part, so the
rows move no web, ai or mcp verdict's table hash.
"""

from __future__ import annotations

import functools
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, NamedTuple

import yaml

from knight import parse
from knight.verify import VerifyError, web

TABLE_PATH = web.TABLE_PATH
PROBES = 1  # second probes a verdict rests on: a fingerprint reads the same replies every time
TYPE = "scout.exposed_agent_platform"  # the finding type the rows judge, as a finding's standards name it
PLATFORMS = tuple(p.id for p in parse.AGENT_PLATFORMS)
# Each row: the fields the second probe's record must share with the finding, and the one it must share when both read it.
RULE = {"same": ["platform", "auth_required"], "same_when_both_read": ["version"]}
AUTH_VALUES = ("yes", "no")
# The auth basis a platform record can carry (parse.agent_platform_v1): derived when a credential challenge was seen,
# inferred otherwise. A scout finding carries this through (findings.candidate_scout), and only `no` findings are kept,
# whose basis is always inferred.
BASIS_VALUES = ("derived", "inferred")
# The fixed words of a verdict's reason.
REPRODUCED = "the second probe names the platform at the finding's origin, and none of its fingerprint paths answered 401 or 403"
GONE = "the second probe does not name the platform at the finding's origin"
NOTHING = "the second probe names no platform at all, as a probe that got no reply names none, so it cannot judge the finding"
ASKS = "the second probe names the platform, and it now asks for credentials"

Platforms = Sequence[Mapping[str, Any]] | None


class Table(NamedTuple):
    """The scout rows as loaded and checked."""

    sha256: str  # of the scout part's canonical JSON, with the table's version
    rows: dict[str, Any]


class Verdict(NamedTuple):
    """What the second probe showed: the result, whether it names the platform (None: it cannot say), the version it
    read and the auth value it gave (None when it names no platform), the criteria rows' hash, and why. All but the
    result, the hash and the reason are None for inconclusive."""

    result: str
    present: bool | None
    version: str | None
    auth_required: str | None
    criteria_sha256: str
    reason: str


def primary_path(platform: str) -> str:
    """The path a platform's finding is located at: its first deciding path in parse.AGENT_PLATFORMS."""
    (row,) = [p for p in parse.AGENT_PLATFORMS if p.id == platform]
    return next(path.path for path in row.paths if path.role == "decides")


def asks_always(platform: str) -> bool:
    """Whether the table says the platform asks for credentials whenever it is identified."""
    return any(p.id == platform and p.credentials for p in parse.AGENT_PLATFORMS)


def version_text(value: Any) -> bool:
    """A version as the parser keeps one: None, or digits and dots of at most parse.AGENT_VERSION characters."""
    return value is None or (isinstance(value, str) and len(value) <= parse.AGENT_VERSION and parse.AGENT_VERSION_TEXT.fullmatch(value) is not None)


def table_problems(doc: Any) -> list[str]:
    """What is wrong with the scout part of a parsed table, one line each; empty when it may be used."""
    body = doc.get("verification") if isinstance(doc, dict) else None
    part = body.get("scout") if isinstance(body, dict) else None
    if not isinstance(part, dict) or list(part) != list(PLATFORMS):
        return [f"{TABLE_PATH}: verification.scout holds one row for each platform of parse.AGENT_PLATFORMS, and no other"]
    return [f"{TABLE_PATH}: scout.{key}: the row holds same, platform and auth_required, and same_when_both_read, version"
            for key, row in part.items() if row != RULE]


def load(root: Path) -> dict[str, Any]:
    """The table under `root`, its scout part checked; VerifyError says what is wrong."""
    try:
        doc = yaml.safe_load((root / TABLE_PATH).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise VerifyError(f"cannot read {TABLE_PATH}: {exc}") from exc
    problems = table_problems(doc)
    if problems:
        raise VerifyError("; ".join(problems))
    table: dict[str, Any] = doc
    return table


@functools.cache
def table() -> Table:
    """The scout rows under the repository root, loaded and checked on first use; VerifyError says what is wrong, and is not cached."""
    body = load(web._root())["verification"]
    rows: dict[str, Any] = body["scout"]
    return Table(web.table_sha256({"verification": {"version": body.get("version"), "scout": rows}}), rows)


def _key(finding: Mapping[str, Any]) -> tuple[str, str | None] | None:
    """The finding's platform and version, or None when it names no exposed platform of the table to judge."""
    standards, severity = finding.get("standards"), finding.get("severity")
    if not isinstance(standards, Mapping) or not isinstance(severity, Mapping) or standards.get("type") != TYPE:
        return None
    platform, version = standards.get("platform"), standards.get("version")
    if not isinstance(platform, str) or platform not in PLATFORMS or asks_always(platform) or not version_text(version):
        return None
    if severity.get("auth_required") != "no":
        return None
    return platform, version


def judge(finding: Mapping[str, Any], platforms: Platforms) -> Verdict:
    """The verdict a second probe's platform records give on a scout finding: whether the finding's platform is still
    named at its origin with auth_required no, and the same version when both calls read one. The finding's version is
    the one its newest source read (findings._scout_fold), so after an upgrade one new first probe lets the next second
    probe judge it."""
    criteria = table().sha256

    def cannot(reason: str) -> Verdict:
        return Verdict("inconclusive", None, None, None, criteria, reason)

    key = _key(finding)
    if key is None:
        return cannot(f"the finding names no {TYPE} platform of the table whose fingerprint paths answered no 401 or 403, so no probe can judge it")
    if platforms is None:
        return cannot("the second probe did not finish or its output was refused, so it cannot judge the finding")
    if isinstance(platforms, (str, bytes, Mapping)) or not isinstance(platforms, Sequence) or not all(isinstance(r, Mapping) for r in platforms):
        return cannot("the second probe's output is not a list of platform records")
    platform, version = key
    if not platforms:
        return cannot(NOTHING)
    held = [r for r in platforms if r.get("platform") == platform]
    if not held:
        return Verdict("not_reproduced", False, None, None, criteria, GONE)
    if len(held) != 1:
        return cannot(f"the second probe names the platform {len(held)} times, and a verdict needs one record of it")
    record = held[0]
    if record.get("auth_required") not in AUTH_VALUES or not version_text(record.get("version")):
        return cannot("the second probe's record of the platform does not hold an auth value and a version of the parser's shape")
    then = record["version"]
    # The auth value is judged before the version, as plan Decision 10 reads: a platform that now asks for credentials
    # is not_reproduced whatever version it reads, since an upgrade that turns credentials on is the usual fix.
    if record["auth_required"] == "yes":
        return Verdict("not_reproduced", True, then, "yes", criteria, ASKS)
    # One whose fingerprint paths still ask for no credentials under another version may be another deployment, so it says nothing sure.
    if version is not None and then is not None and then != version:
        return cannot("the second probe read another version of the platform than the first, so the two may not have seen one deployment")
    return Verdict("reproduced", True, then, "no", criteria, REPRODUCED)
