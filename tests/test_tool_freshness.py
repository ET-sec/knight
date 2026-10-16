"""scripts/tool_freshness.py without the network: which tags count as newer, which scanner matches
count, how the issue renders, and that the one tracking issue is never duplicated."""

import importlib.util
import json
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("tool_freshness_under_test", REPO / "scripts" / "tool_freshness.py")
tf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tf)


@pytest.mark.parametrize("pinned, tags, want", [
    ("3.12-slim-trixie", ["3.11-slim-trixie", "3.12-slim-trixie", "3.14-slim-trixie", "3.13-slim-trixie",
                          "3.15-slim-bookworm", "3.14.0-slim-trixie", "3.15.0rc1-slim-trixie", "latest"],
     ["3.13-slim-trixie", "3.14-slim-trixie"]),
    ("7.98-r2", ["7.98-r1", "7.98-r2", "7.98-r3", "7.98", "7.99-r0", "7.99-r0-alpha"], ["7.98-r3", "7.99-r0"]),
    ("v2.6.1", ["v2.6.0", "v2.6.10", "v2.6.2", "2.7.0", "v2.7.0-rc.1", "v3.0.0"], ["v2.6.2", "v2.6.10", "v3.0.0"]),
    ("3.22.6", ["3.22.7", "3.23.0", "3.23", "edge", "3.24.2"], ["3.22.7", "3.23.0", "3.24.2"]),
    ("latest", ["1.0.0", "latest"], []),
])
def test_newer_means_the_same_shape_and_higher(pinned, tags, want):
    assert tf.newer_tags(pinned, tags) == want


def test_the_epoch_is_not_a_publish_date():
    assert tf.parse_date("1970-01-01T00:00:00Z") is None
    assert str(tf.parse_date("2026-10-06T20:41:29.123456789Z")) == "2026-10-06"


def match(vid, severity, state="fixed", source="", name="libssl3", version="3.5.5-r0"):
    return {"vulnerability": {"id": vid, "severity": severity, "fix": {"state": state}, "dataSource": source},
            "artifact": {"name": name, "version": version}}


def test_only_fixable_critical_and_high_count_once_each():
    report = {"matches": [
        match("CVE-2026-1", "High", source="https://security.alpinelinux.org/vuln/CVE-2026-1"),
        match("CVE-2026-1", "High", name="libcrypto3"),
        match("CVE-2026-2", "Critical"),
        match("GHSA-aaaa-bbbb-cccc", "High", source="not a url"),
        match("CVE-2026-3", "Medium"),
        match("CVE-2026-4", "Critical", state="not-fixed"),
        match("<script>", "Critical"),
    ]}
    got = tf.fixable(report)
    assert [(a["id"], a["severity"], a["url"]) for a in got] == [
        ("CVE-2026-2", "Critical", "https://nvd.nist.gov/vuln/detail/CVE-2026-2"),
        ("CVE-2026-1", "High", "https://security.alpinelinux.org/vuln/CVE-2026-1"),
        ("GHSA-aaaa-bbbb-cccc", "High", "https://github.com/advisories/GHSA-aaaa-bbbb-cccc"),
    ]
    assert got[1]["packages"] == ["libssl3 3.5.5-r0", "libcrypto3 3.5.5-r0"]


def row(**over):
    base = {"name": "nmap", "kind": "image", "ref": "x", "pinned": "7.98-r2", "used_in": ["profiles/scout/nmap.yaml:12"],
            "problem": "", "latest": "7.98-r2", "days_behind": 0, "behind": False, "advisories": [], "scanned": True}
    return base | over


def report(rows, errors=(), unpinned=()):
    r = {"checked": "2026-10-16", "rows": rows, "errors": list(errors), "unpinned": list(unpinned)}
    r["findings"] = any(x["behind"] or x["advisories"] or x["problem"] for x in rows)
    r["fingerprint"] = tf.fingerprint(r)
    return r


def test_the_issue_table_has_every_column_and_escapes_what_it_quotes():
    adv = [{"id": "CVE-2026-1", "severity": "High", "url": "https://example.test/a) [x](https://evil.test", "packages": []},
           {"id": "CVE-2026-2", "severity": "Critical", "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-2", "packages": []}]
    body = tf.render(report([row(latest="7.99-r0 | <b>", behind=True, days_behind=12, advisories=adv),
                             row(name="opa", kind="release", scanned=False)]))
    assert "| Tool | Pinned | Latest | Days behind | Fixable Critical/High | Advisories |" in body
    assert "| nmap (profiles/scout/nmap.yaml:12) | 7.98-r2 | 7.99-r0 b | 12 | 2 | CVE-2026-1 (H), [CVE-2026-2 (C)](https://nvd.nist.gov/vuln/detail/CVE-2026-2) |" in body
    assert "| opa (profiles/scout/nmap.yaml:12) | 7.98-r2 | 7.98-r2 | 0 | n/a | none |" in body
    assert "evil.test" not in body


def test_a_lab_target_is_checked_for_freshness_but_not_scanned():
    body = tf.render(report([row(name="juice-shop", scanned=False, not_scanned=tf.NOT_SCANNED["docker.io/bkimminich/juice-shop"])]))
    assert "| 0 | not scanned: deliberately vulnerable lab target | none |" in body


def test_the_fingerprint_ignores_the_date():
    a, b = report([row()]), report([row()])
    b["checked"] = "2026-10-17"
    assert tf.fingerprint(a) == tf.fingerprint(b)
    assert tf.fingerprint(a) != tf.fingerprint(report([row(latest="7.99-r0", behind=True)]))


class FakeGH:
    def __init__(self, issues):
        self.issues = issues
        self.calls = []

    def __call__(self, *args):
        self.calls.append(args)
        if args[:2] == ("issue", "list"):
            return json.dumps(self.issues)
        if args[:2] == ("issue", "create"):
            return "https://github.com/ET-sec/knight/issues/99\n"
        return ""

    def verbs(self):
        return [c[1] for c in self.calls if c[1] != "list"]


def issue(number, state="OPEN", body="", title=tf.TITLE):
    return {"number": number, "title": title, "state": state, "body": body}


def sync(monkeypatch, issues, r):
    fake = FakeGH(issues)
    monkeypatch.setattr(tf, "gh", fake)
    return tf.sync_issue(r, tf.render(r)), fake


BEHIND = [row(latest="7.99-r0", behind=True, days_behind=3)]


def test_findings_open_one_issue_when_there_is_none(monkeypatch):
    did, fake = sync(monkeypatch, [issue(5, title="Tool freshness for the lab")], report(BEHIND))
    assert did.startswith("opened")
    assert fake.verbs() == ["create"]


def test_findings_update_the_open_issue_and_never_open_a_second(monkeypatch):
    did, fake = sync(monkeypatch, [issue(7), issue(3, state="CLOSED")], report(BEHIND))
    assert did == "updated #7"
    assert fake.verbs() == ["edit"]


def test_an_unchanged_state_leaves_the_issue_alone(monkeypatch):
    r = report(BEHIND)
    did, fake = sync(monkeypatch, [issue(7, body=tf.render(r))], r)
    assert did == "unchanged #7"
    assert fake.verbs() == []


def test_findings_reopen_the_newest_closed_issue(monkeypatch):
    did, fake = sync(monkeypatch, [issue(3, state="CLOSED"), issue(9, state="CLOSED")], report(BEHIND))
    assert did == "reopened #9"
    assert fake.verbs() == ["reopen", "edit"]


def test_everything_current_closes_the_issue(monkeypatch):
    did, fake = sync(monkeypatch, [issue(7)], report([row()]))
    assert did == "closed #7"
    assert fake.verbs() == ["comment", "close"]


def test_a_failed_lookup_never_closes_the_issue(monkeypatch):
    did, fake = sync(monkeypatch, [issue(7)], report([row()], errors=["x: upstream check failed"]))
    assert did.startswith("left alone")
    assert fake.verbs() == []
