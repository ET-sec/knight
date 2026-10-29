"""Findings: what a scanner reported, as candidate records the verifier and the report build on.

A finding starts as a `candidate` built from one parsed scanner alert. Only
the verifier moves it to `verified`, after a second tool reproduces it, and
the verifier or the tester of record moves it to `dropped`, each with the
evidence decision 0019 asks for (docs/decisions/0019-finding-record.md).
Nothing here sets either status yet: the verifier is the next step of M3.

The engagement's audit chain is the index: findings come only from the run
records it vouches for, read through records.py, so a planted record the
chain does not name is never read, and a record or evidence file whose bytes
no longer match their hashes stops the listing. An alert counts only for the
origin the call was approved for: the target, or the address the gate
approved, on the scheme and port the run record says the call used.

A finding's id is stable: a hash of the engagement, the target as the gate
approved it, the place (scheme, port, method, path, parameter) and the
scanner's rule (plugin id and alert reference). The same alert at the same
place in a later scan is the same finding, with one more source. Nothing in
the id is free text a target wrote except the path and parameter, which the
parser has already percent-encoded or cleaned and capped.

Every text field a target could have written (title, path, parameter,
evidence, attack) stays inert text; renderers pass it through output.py.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from knight import loot, records, schema
from knight.gate import repo_root

SCHEMA_ID = "knight.finding/1"
STATUSES = ("candidate", "verified", "dropped")
# Which record field holds scanner alerts, and the tool and parser each came from.
ALERT_PARSERS = {"zap": "zap_json_v1"}

# OWASP Top 10 2021: the CWE ids each category lists under "List of Mapped CWEs"
# (https://owasp.org/Top10/, read 2026-10-16). CWE-259 is listed under both A02 and A07.
OWASP_TOP10_2021: dict[str, tuple[int, ...]] = {
    "A01:2021": (22, 23, 35, 59, 200, 201, 219, 264, 275, 276, 284, 285, 352, 359, 377, 402, 425, 441, 497, 538, 540, 548, 552, 566, 601, 639, 651, 668, 706, 862, 863, 913, 922, 1275),
    "A02:2021": (259, 261, 296, 310, 319, 321, 322, 323, 324, 325, 326, 327, 328, 329, 330, 331, 335, 336, 337, 338, 340, 347, 523, 720, 757, 759, 760, 780, 818, 916),
    "A03:2021": (20, 74, 75, 77, 78, 79, 80, 83, 87, 88, 89, 90, 91, 93, 94, 95, 96, 97, 98, 99, 100, 113, 116, 138, 184, 470, 471, 564, 610, 643, 644, 652, 917),
    "A04:2021": (73, 183, 209, 213, 235, 256, 257, 266, 269, 280, 311, 312, 313, 316, 419, 430, 434, 444, 451, 472, 501, 522, 525, 539, 579, 598, 602, 642, 646, 650, 653, 656, 657, 799, 807, 840, 841, 927, 1021, 1173),
    "A05:2021": (2, 11, 13, 15, 16, 260, 315, 520, 526, 537, 541, 547, 611, 614, 756, 776, 942, 1004, 1032, 1174),
    "A06:2021": (937, 1035, 1104),
    "A07:2021": (255, 259, 287, 288, 290, 294, 295, 297, 300, 302, 304, 306, 307, 346, 384, 521, 613, 620, 640, 798, 940, 1216),
    "A08:2021": (345, 353, 426, 494, 502, 565, 784, 829, 830, 915),
    "A09:2021": (117, 223, 532, 778),
    "A10:2021": (918,),
}


class FindingError(Exception):
    """Findings cannot be listed from records the audit chain vouches for."""


def owasp_top10_2021(cwe: int | None) -> list[str]:
    """The OWASP Top 10 2021 categories that list this CWE, in order; empty when none does."""
    return [cat for cat, cwes in OWASP_TOP10_2021.items() if cwe in cwes]


def finding_schema(root: Path | None = None) -> dict[str, Any]:
    return json.loads(((root or repo_root()) / "schemas" / "finding.schema.json").read_text(encoding="utf-8"))


def problems(finding: Any) -> list[str]:
    """Every way a finding breaks schemas/finding.schema.json or a rule of decision 0019 the schema cannot state; empty when it fits."""
    s = finding_schema()
    out: list[str] = []
    schema.validate(finding, s, s, "finding", out)
    # The replay must come from a second tool, never the scanner that reported the finding.
    if isinstance(finding, dict):
        rep, by = finding.get("reproduce"), finding.get("found_by")
        if isinstance(rep, dict) and isinstance(by, dict) and rep.get("tool") is not None and rep.get("tool") == by.get("tool"):
            out.append(f"finding.reproduce.tool: {rep['tool']!r} is the tool that reported the finding; the replay needs a second tool")
    return out


def finding_id(engagement: str, target: str, alert: dict[str, Any]) -> str:
    """The same rule at the same place in the same engagement gives the same id, whatever run saw it."""
    key = {
        "engagement": engagement,
        "target": target,
        "scheme": alert["scheme"],
        "port": alert["port"],
        "method": alert["method"],
        "path": alert["path"],
        "param": alert.get("param"),
        "plugin_id": alert["plugin_id"],
        "alert_ref": alert["alert_ref"],
    }
    return "F-" + hashlib.sha256(json.dumps(key, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:24]


def _url(alert: dict[str, Any]) -> str:
    default = 443 if alert["scheme"] == "https" else 80
    host = f"[{alert['host']}]" if ":" in alert["host"] else alert["host"]
    return f"{alert['scheme']}://{host}" + ("" if alert["port"] == default else f":{alert['port']}") + alert["path"]


def candidate(engagement: str, call: dict[str, Any], alert: dict[str, Any], source: dict[str, Any]) -> dict[str, Any]:
    """One candidate finding from one parsed alert and the chain entry that vouches for it."""
    target = records.canonical_target(call["target"])
    return {
        "schema": SCHEMA_ID,
        "id": finding_id(engagement, target, alert),
        "engagement": engagement,
        "status": "candidate",
        "title": alert["alert"],
        "target": target,
        "location": {
            "url": _url(alert),
            "scheme": alert["scheme"],
            "host": alert["host"],
            "port": alert["port"],
            "path": alert["path"],
            "path_truncated": alert["path_truncated"],
            "method": alert["method"],
            "param": alert.get("param"),
        },
        "standards": {
            "cwe": alert.get("cwe"),
            "owasp_top10_2021": owasp_top10_2021(alert.get("cwe")),
            "wasc": alert.get("wasc"),
            "zap_plugin_id": alert["plugin_id"],
            "zap_alert_ref": alert["alert_ref"],
        },
        # As the scanner reported them; Knight's own priority comes later, from the formula.
        "severity": {"scale": "zap", "risk": alert["risk"], "confidence": alert["confidence"]},
        "evidence_excerpt": alert.get("evidence"),
        "attack": alert.get("attack"),
        "basis": "derived",
        "found_by": {"lane": call["lane"], "tool": call["tool"], "profile": call.get("profile"), "parser": ALERT_PARSERS[call["tool"]]},
        "sources": [source],
        "reproduce": {},
        "verification": None,
    }


def _origin(body: dict[str, Any], name: str) -> tuple[str, int]:
    """The scheme and port the call used, as its run record states them; the call's own inputs must agree."""
    origin = body.get("origin")
    if not isinstance(origin, dict) or origin.get("scheme") not in ("http", "https") or type(origin.get("port")) is not int or not 1 <= origin["port"] <= 65535:
        raise FindingError(f"record {name} does not say which scheme and port its call used")
    inputs = body["call"].get("inputs") or {}
    for key in ("scheme", "port"):
        if key in inputs and inputs[key] != origin[key]:
            raise FindingError(f"record {name} says the call used {key} {origin[key]!r}, but the call asked for {inputs[key]!r}")
    return origin["scheme"], origin["port"]


def collect(engagement: str) -> list[dict[str, Any]]:
    """Every candidate finding from the run records the engagement's audit chain vouches for, ordered by id."""
    found: dict[str, dict[str, Any]] = {}
    try:
        _head, vouched = records.vouched_records(engagement)
        for entry, data, body in vouched:
            alerts = body.get("alerts")
            if alerts is None:
                continue
            name = data["record"]
            call = body["call"]
            if call.get("tool") not in ALERT_PARSERS or not isinstance(alerts, list):
                raise FindingError(f"record {name} holds alerts from a tool that reports none")
            if not alerts:
                continue
            # A record written before loot.py carries the values; the same scrub moves them to the store at read time (LOOT-01).
            alerts, _ = loot.scrub(engagement, data["run_id"], call["tool"], alerts, loot.FIELDS[ALERT_PARSERS[call["tool"]]])
            evidence = records.evidence_digest(body, name)
            scheme, port = _origin(body, name)
            target = records.canonical_target(call["target"])
            approved = call.get("resolved_address")
            source = {
                "run_id": data["run_id"],
                "chain_seq": entry["seq"],
                "record": name,
                "record_sha256": data["record_sha256"],
                "evidence_sha256": evidence,
                "resolved_address": approved,
            }
            for alert in alerts:
                if not isinstance(alert, dict) or not isinstance(alert.get("host"), str):
                    raise FindingError(f"record {name} holds an alert that is not a mapping with a host")
                # An alert speaks only for the origin the gate approved: its target or address, on the call's scheme and port.
                if alert["host"] not in (target, approved):
                    raise FindingError(f"record {name} holds an alert for {alert['host']}, a host the gate did not approve for this call")
                if (alert.get("scheme"), alert.get("port")) != (scheme, port):
                    raise FindingError(f"record {name} holds an alert for {alert.get('scheme')}://{alert['host']}:{alert.get('port')}, not the scheme and port the call used ({scheme}, {port})")
                try:
                    f = candidate(engagement, call, alert, source)
                except (KeyError, TypeError) as exc:
                    raise FindingError(f"record {name} holds an alert without the fields a finding needs: {exc}") from exc
                if f["id"] in found:
                    if source not in found[f["id"]]["sources"]:
                        found[f["id"]]["sources"].append(source)
                    continue
                found[f["id"]] = f
    except (records.RecordError, loot.LootError) as exc:
        raise FindingError(str(exc)) from exc
    # Checked once every source is merged in, so a finding that grew past what the schema allows is caught too.
    for f in found.values():
        wrong = problems(f)
        if wrong:
            raise FindingError(f"finding {f['id']} breaks the schema: {wrong[0]}")
    return [found[k] for k in sorted(found)]
