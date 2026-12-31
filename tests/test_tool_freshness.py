"""scripts/tool_freshness.py without the network: which tags count as newer, which scanner matches
count, how the issue renders, that the one tracking issue is never duplicated, and that a folder with a tool lock
is built only from a context the verified fetch staged."""

import datetime as dt
import gzip
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest
from test_supply_fetch import FakeHTTPS, Keys, no_network  # noqa: F401  no_network fails any test that reaches a socket

from knight import images, layout, supply, tools
from test_supply_lock import calls_proposed

REPO = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(f"{name}_freshness_test", REPO / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod  # dataclasses look their module up by name
    spec.loader.exec_module(mod)
    return mod


tf = load("tool_freshness")
pins = load("pins")
TODAY = dt.date(2026, 10, 16)
D1, D2 = ("sha256:" + c * 64 for c in "12")


@pytest.mark.parametrize("pinned, tags, want", [
    ("3.12-slim-trixie", ["3.11-slim-trixie", "3.12-slim-trixie", "3.14-slim-trixie", "3.13-slim-trixie",
                          "3.15-slim-bookworm", "3.14.0-slim-trixie", "3.15.0rc1-slim-trixie", "latest"],
     ["3.13-slim-trixie", "3.14-slim-trixie"]),
    ("7.98-r2", ["7.98-r1", "7.98-r2", "7.98-r3", "7.98", "7.99-r0", "7.99-r0-alpha"], ["7.98-r3", "7.99-r0"]),
    ("v2.6.1", ["v2.6.0", "v2.6.10", "v2.6.2", "2.7.0", "v2.7.0-rc.1", "v3.0.0"], ["v2.6.2", "v2.6.10", "v3.0.0"]),
    ("3.22.6", ["3.22.7", "3.23.0", "3.23", "edge", "3.24.2"], ["3.22.7", "3.23.0", "3.24.2"]),
    ("release-20261012.0", ["release-20261005.0", "release-20261012.0", "release-20261019.0", "20261026.0",
                            "release-20261026.0-rc1"], ["release-20261019.0"]),
])
def test_newer_means_the_same_shape_and_higher(pinned, tags, want):
    assert tf.newer_tags(pinned, tags) == want


@pytest.mark.parametrize("pinned", ["latest", "1.2.3_ubuntu", "stable-slim", ""])
def test_a_tag_with_no_comparable_version_is_an_error_not_current(pinned):
    with pytest.raises(ValueError, match="cannot be compared"):
        tf.newer_tags(pinned, ["1.0.0", "1.2.4_ubuntu", "latest"])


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
    ]}
    got = tf.fixable(report)
    assert [(a["id"], a["severity"], a["url"]) for a in got] == [
        ("CVE-2026-2", "Critical", "https://nvd.nist.gov/vuln/detail/CVE-2026-2"),
        ("CVE-2026-1", "High", "https://security.alpinelinux.org/vuln/CVE-2026-1"),
        ("GHSA-aaaa-bbbb-cccc", "High", "https://github.com/advisories/GHSA-aaaa-bbbb-cccc"),
    ]
    assert got[1]["packages"] == ["libssl3 3.5.5-r0", "libcrypto3 3.5.5-r0"]


def test_no_match_is_dropped_whatever_its_id_looks_like():
    report = {"matches": [match("ALAS2-2024-2512", "High", source="https://alas.aws.amazon.com/AL2/ALAS-2024-2512.html"),
                          match("ALAS2023-2024-456", "Critical"),
                          match("<script>", "Critical", source="https://evil.test/x"),
                          match("", "High")]}
    got = tf.fixable(report)
    assert sorted(a["id"] for a in got) == sorted(["ALAS2-2024-2512", "ALAS2023-2024-456", "<script>", "unnamed"])
    body = tf.render(report_of([row(advisories=got)]))
    assert "[ALAS2-2024-2512 (H)](https://alas.aws.amazon.com/AL2/ALAS-2024-2512.html)" in body
    assert "ALAS2023-2024-456 (C)" in body
    # An id that fails the safe-id check is plain text through cell(), with no link even to an https URL.
    assert "script (C)" in body and "evil.test" not in body and "<script>" not in body
    assert "| 4 |" in body


def test_lower_case_severity_counts():
    got = tf.fixable({"matches": [match("CVE-2026-9", "critical"), match("CVE-2026-8", "HIGH")]})
    assert [(a["id"], a["severity"]) for a in got] == [("CVE-2026-9", "Critical"), ("CVE-2026-8", "High")]


@pytest.mark.parametrize("output", [{}, {"matches": None}, {"matches": "x"}, [], {"matches": [{"vulnerability": None}]}])
def test_scanner_output_without_a_matches_list_is_an_error_not_clean(output):
    with pytest.raises(ValueError):
        tf.fixable(output)


def test_a_critical_match_with_no_fix_object_is_an_error_not_a_crash_or_a_skip():
    m = match("CVE-2026-7", "Critical")
    del m["vulnerability"]["fix"]
    with pytest.raises(ValueError, match="no fix"):
        tf.fixable({"matches": [m]})
    m["vulnerability"]["fix"] = ["fixed"]
    with pytest.raises(ValueError, match="no fix"):
        tf.fixable({"matches": [m]})
    # A Medium with no fix object is not counted either way, and does not stop the scan.
    low = match("CVE-2026-6", "Medium")
    del low["vulnerability"]["fix"]
    assert tf.fixable({"matches": [low]}) == []


def row(**over):
    base = {"name": "nmap", "kind": "image", "ref": "x", "pinned": "7.98-r2", "used_in": ["profiles/scout/nmap.yaml:12"],
            "problem": "", "latest": "7.98-r2", "days_behind": 0, "behind": False, "advisories": [], "scanned": True,
            "not_scanned": ""}
    return base | over


def report(rows, errors=(), unpinned=()):
    r = {"checked": "2026-10-16", "rows": rows, "errors": list(errors), "unpinned": list(unpinned)}
    r["findings"] = any(x["behind"] or x["advisories"] or x["problem"] for x in rows)
    r["fingerprint"] = tf.fingerprint(r)
    return r


report_of = report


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
            ours = "--app" in args and args[args.index("--app") + 1] == "github-actions"
            return json.dumps([i for i in self.issues if not (ours and i.get("stranger"))])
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


def test_an_issue_a_stranger_opened_under_the_same_title_is_never_taken_for_ours(monkeypatch):
    # On a public repository anyone can open one. Its author can edit its text at any time, so the table there would be theirs.
    r = report(BEHIND)
    for theirs in (issue(3), issue(3, body=tf.render(r)), issue(99, state="CLOSED")):
        did, fake = sync(monkeypatch, [theirs | {"stranger": True}, issue(7)], r)
        assert did == "updated #7" and [c[2] for c in fake.calls if c[1] == "edit"] == ["7"]
        did, fake = sync(monkeypatch, [theirs | {"stranger": True}], r)
        assert did.startswith("opened") and fake.verbs() == ["create"]


def test_findings_reopen_the_newest_closed_issue(monkeypatch):
    did, fake = sync(monkeypatch, [issue(3, state="CLOSED"), issue(9, state="CLOSED")], report(BEHIND))
    assert did == "reopened #9"
    assert fake.verbs() == ["reopen", "edit"]


def test_everything_current_closes_the_issue(monkeypatch):
    did, fake = sync(monkeypatch, [issue(7)], report([row()]))
    assert did == "closed #7"
    assert fake.verbs() == ["comment", "close"]


def test_the_closing_comment_claims_only_the_pins_the_check_follows(monkeypatch):
    # A tool lock's artifacts are looked up only for the tools pins.RELEASE_LISTS names, Ghidra and LIEF; REA's npm
    # packages, Gradle and guava stand in tool locks and are never looked up, so "every pin" would say too much.
    _, fake = sync(monkeypatch, [issue(7)], report([row()]))
    [body] = [c[c.index("--body") + 1] for c in fake.calls if c[1] == "comment"]
    assert body.startswith("Every pin the check follows is current"), body
    assert "the other artifacts a tool lock pins" in body and "are not looked up" in body


def test_failed_checks_reopen_a_closed_issue_instead_of_leaving_it_clean(monkeypatch):
    did, fake = sync(monkeypatch, [issue(3, state="CLOSED")], report([row()], errors=["x: upstream check failed"]))
    assert did == "reopened #3"
    assert fake.verbs() == ["reopen", "comment"]
    assert "x: upstream check failed" in fake.calls[-1][-1]


def test_failed_checks_open_an_issue_when_there_is_none(monkeypatch):
    did, fake = sync(monkeypatch, [], report([row()], errors=["x: upstream check failed"]))
    assert did.startswith("opened")
    assert fake.verbs() == ["create"]


def test_a_failed_lookup_never_closes_the_issue(monkeypatch):
    did, fake = sync(monkeypatch, [issue(7)], report([row()], errors=["x: upstream check failed"]))
    assert did == "commented on #7"
    assert fake.verbs() == ["comment"]


# --- fail closed: the issue closes only when every check ran and found nothing -------------------------


def test_an_unscanned_image_with_no_reason_never_closes_the_issue(monkeypatch):
    r = tf.vet(report([row(scanned=False)]))
    assert any("not scanned" in e for e in r["errors"])
    did, fake = sync(monkeypatch, [issue(7)], r)
    assert did == "commented on #7"
    assert fake.verbs() == ["comment"]


def test_a_report_with_no_rows_never_closes_the_issue(monkeypatch):
    r = tf.vet(report([]))
    assert r["errors"] == ["no pins were found, so nothing was checked"]
    did, fake = sync(monkeypatch, [issue(7)], r)
    assert did == "commented on #7"
    assert fake.verbs() == ["comment"]


def test_a_row_whose_upstream_was_never_read_never_closes_the_issue(monkeypatch):
    r = tf.vet(report([row(latest="")]))
    assert any("upstream was not checked" in e for e in r["errors"])
    did, _ = sync(monkeypatch, [issue(7)], r)
    assert did == "commented on #7"


@pytest.mark.parametrize("field, value", [
    ("fingerprint", "0123456789abcdeg"), ("fingerprint", "x --> <b>"), ("fingerprint", "0123"),
    ("checked", "2026-10-16 <b>"), ("checked", "16/10/2026"), ("checked", 20261016),
])
def test_report_fields_written_unescaped_are_validated(field, value):
    r = report([row()])
    r[field] = value
    with pytest.raises(tf.BadReport):
        tf.vet(r)


@pytest.mark.parametrize("days", ["3 | x", True, 1.5, [3]])
def test_days_behind_is_a_whole_number_or_nothing(days):
    with pytest.raises(tf.BadReport):
        tf.vet(report([row(days_behind=days)]))
    assert tf.vet(report([row(days_behind=None)]))["errors"] == []


def test_only_unpinned_references_open_the_issue(monkeypatch):
    r = tf.vet(report([row()], unpinned=["lab/compose.yaml:5: example/x:1 is not pinned by digest"]))
    did, fake = sync(monkeypatch, [], r)
    assert did.startswith("opened")
    assert fake.verbs() == ["create"]


class StubPins:
    """Stands in for scripts/pins.py discovery."""

    def __init__(self, rows, unpinned=(), builds=(), apk=()):
        self.result = (list(rows), list(unpinned), list(builds), list(apk))

    def __call__(self):
        return self.result


def image_pin(**over):
    p = pins.Pin("image", "probe", "profiles/scout/probe.yaml", 3, f"example/probe:1.2.3@{D1}", "docker.io",
                 "example/probe", "1.2.3", D1, version="1.2.3", used_in=["profiles/scout/probe.yaml:3"])
    for k, v in over.items():
        setattr(p, k, v)
    return p


def release_pin():
    return pins.Pin("release", "opa", ".github/workflows/ci.yml", 8, "open-policy-agent/opa@1.15.2",
                    upstream="open-policy-agent/opa", version="1.15.2", used_in=[".github/workflows/ci.yml:8"])


class FakeRegistry:
    def __init__(self, tags=(), dates=None, same=True, now="sha256:" + "9" * 64):
        self.tag_list, self.dates, self.same, self.now = list(tags), dates or {}, same, now

    def __call__(self, host):  # stands in for the Registry class
        return self

    def same_image(self, repo, tag, pinned):
        return self.same, (pinned if self.same else self.now)

    def tags(self, repo):
        return self.tag_list

    def created(self, repo, ref):
        return self.dates.get(ref)


def fail(*args, **kwargs):
    raise RuntimeError("upstream is down")


def test_check_records_every_failure_and_the_issue_says_so(tmp_path, monkeypatch):
    monkeypatch.setattr(tf, "find_pins", StubPins([image_pin(), release_pin()]))
    monkeypatch.setattr(tf, "Registry", fail)
    monkeypatch.setattr(tf, "github", fail)
    monkeypatch.setattr(tf, "grype_scan", fail)
    r = tf.check(tmp_path, "grype", TODAY)
    assert any("upstream check failed" in e and "example/probe" in e for e in r["errors"])
    assert any("upstream check failed" in e and "opa" in e for e in r["errors"])
    assert any("scan failed" in e for e in r["errors"])
    assert json.loads((tmp_path / "report.json").read_text())["errors"] == r["errors"]
    did, fake = sync(monkeypatch, [issue(7)], tf.vet(r))
    assert did == "commented on #7"
    assert fake.verbs() == ["comment"]


def test_a_run_without_the_scanner_never_reads_clean(tmp_path, monkeypatch):
    monkeypatch.setattr(tf, "find_pins", StubPins([image_pin()]))
    monkeypatch.setattr(tf, "Registry", FakeRegistry(tags=["1.2.3"]))
    r = tf.check(tmp_path, None, TODAY)
    assert r["findings"] is False
    assert any("not scanned" in e for e in r["errors"])
    did, fake = sync(monkeypatch, [issue(7)], tf.vet(r))
    assert did == "commented on #7"


def test_a_check_that_finds_no_pins_never_reads_clean(tmp_path, monkeypatch):
    monkeypatch.setattr(tf, "find_pins", StubPins([]))
    r = tf.check(tmp_path, "grype", TODAY)
    assert r["errors"] == ["no pins were found, so nothing was checked"]


def test_a_pin_missing_from_upstream_releases_is_an_error(monkeypatch):
    monkeypatch.setattr(tf, "github", lambda path: [{"tag_name": "v1.16.0", "published_at": "2026-09-01T00:00:00Z"}])
    with pytest.raises(RuntimeError, match="not among"):
        tf.check_release(release_pin(), TODAY)


def test_a_prerelease_pin_is_an_error(monkeypatch):
    monkeypatch.setattr(tf, "github", lambda path: [
        {"tag_name": "v1.15.2", "prerelease": True, "published_at": "2026-09-01T00:00:00Z"},
        {"tag_name": "v1.15.1", "published_at": "2026-08-01T00:00:00Z"}])
    with pytest.raises(RuntimeError, match="not among"):
        tf.check_release(release_pin(), TODAY)


def test_a_v_prefix_on_either_side_still_compares(monkeypatch):
    monkeypatch.setattr(tf, "github", lambda path: [
        {"tag_name": "v1.15.2", "published_at": "2026-09-01T00:00:00Z"},
        {"tag_name": "1.16.0", "published_at": "2026-10-01T00:00:00Z"}])
    got = tf.check_release(release_pin(), TODAY)
    assert (got["latest"], got["behind"], got["days_behind"]) == ("1.16.0", True, 15)


def test_an_image_tag_outside_the_version_pattern_is_an_error(tmp_path, monkeypatch):
    monkeypatch.setattr(tf, "find_pins", StubPins([image_pin(tag="1.2.3_ubuntu", version="1.2.3_ubuntu")]))
    monkeypatch.setattr(tf, "Registry", FakeRegistry(tags=["1.2.3_ubuntu", "1.2.4_ubuntu"]))
    monkeypatch.setattr(tf, "grype_scan", lambda *a, **k: [])
    r = tf.check(tmp_path, "grype", TODAY)
    assert any("cannot be compared" in e for e in r["errors"])


def test_the_tag_list_running_past_its_page_limit_is_an_error(monkeypatch):
    reg = tf.Registry("ghcr.io")
    monkeypatch.setattr(reg, "get", lambda repo, path, accept=None: (
        200, {"Link": '</v2/x/tags/list?last=a&n=1000>; rel="next"'}, b'{"tags": ["1.0.0"]}'))
    with pytest.raises(RuntimeError, match="pages"):
        reg.tags("x")


def apkindex(*packages):
    """An APKINDEX.tar.gz as the Alpine mirrors serve it, holding each (name, version): a signature archive cut
    before its end blocks, then the index archive, each its own gzip stream."""
    text = "".join(f"C:Q1{'A' * 27}=\nP:{name}\nV:{version}\nA:x86_64\n\n" for name, version in packages).encode()
    sig = tarfile.TarInfo(".SIGN.RSA.signing-key.rsa.pub")
    sig.size = 64
    signature = sig.tobuf(tarfile.USTAR_FORMAT) + b"s" * 64 + b"\0" * (512 - 64)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, data in (("DESCRIPTION", b"v3.24 test"), ("APKINDEX", text)):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return gzip.compress(signature) + gzip.compress(buf.getvalue())


def apk_pin(package, revision, line):
    return pins.ApkPin("sandbox/guard/Dockerfile", line, package, revision, "v3.24")


def test_a_dropped_alpine_revision_is_reported(tmp_path, monkeypatch):
    # Failed before its fix: the freshness check read no apk pin, so a revision Alpine had replaced went unreported
    # until a build failed.
    cdn = "https://dl-cdn.alpinelinux.org/alpine/v3.24"
    served = {f"{cdn}/main/{arch}/APKINDEX.tar.gz": apkindex(("iptables", "1.8.13-r1"), ("zlib", "1.4-r0")) for arch in ("x86_64", "aarch64")}
    served |= {f"{cdn}/community/{arch}/APKINDEX.tar.gz": apkindex(("nmap", "7.99-r0")) for arch in ("x86_64", "aarch64")}
    asked = []

    def fake_http(url, headers=None, method="GET"):
        asked.append(url)
        return (200, {}, served[url]) if url in served else (404, {}, b"")

    monkeypatch.setattr(tf, "http", fake_http)
    monkeypatch.setattr(tf, "find_pins", StubPins([], apk=[
        apk_pin("iptables", "1.8.13-r0", 11), apk_pin("zlib", "1.4-r0", 11), apk_pin("zlib", "1.4-r0", 30),
        apk_pin("gone", "1.0-r0", 11)]))
    r = tf.finish(tf.lookups(TODAY), tmp_path)
    got = [(x["name"], x["kind"], x["pinned"], x["latest"], x["behind"], x["used_in"]) for x in r["rows"]]
    assert got == [
        ("iptables (Alpine v3.24)", "apk", "1.8.13-r0", "1.8.13-r1 (1.8.13-r0 dropped)", True, ["sandbox/guard/Dockerfile:11"]),
        ("zlib (Alpine v3.24)", "apk", "1.4-r0", "1.4-r0", False, ["sandbox/guard/Dockerfile:11", "sandbox/guard/Dockerfile:30"]),
        ("gone (Alpine v3.24)", "apk", "1.0-r0", "not in the index (1.0-r0 dropped)", True, ["sandbox/guard/Dockerfile:11"])]
    assert r["errors"] == [] and r["findings"] is True
    assert sorted(asked) == sorted(served)  # each index is read once, however many pins it serves
    body = tf.render(tf.vet(r))
    assert "| iptables (Alpine v3.24) (sandbox/guard/Dockerfile:11) | 1.8.13-r0 | 1.8.13-r1 (1.8.13-r0 dropped) | n/a | n/a | none |" in body
    did, fake = sync(monkeypatch, [], tf.vet(r))
    assert did.startswith("opened")


def test_an_alpine_index_that_cannot_be_read_is_an_error_not_current(tmp_path, monkeypatch):
    monkeypatch.setattr(tf, "http", lambda url, headers=None, method="GET": (503, {}, b""))
    monkeypatch.setattr(tf, "find_pins", StubPins([], apk=[apk_pin("iptables", "1.8.13-r0", 11)]))
    r = tf.finish(tf.lookups(TODAY), tmp_path)
    assert r["rows"][0]["behind"] is False
    assert any(e.startswith("iptables=1.8.13-r0: upstream check failed") and "503" in e for e in r["errors"])
    assert any("iptables=1.8.13-r0: upstream was not checked" == e for e in r["errors"])


# --- days behind ----------------------------------------------------------------------------------------


def test_days_behind_counts_from_the_first_newer_release_after_the_pin():
    # alpine 3.22.6 was built on 2026-09-17, while 3.23.0 dates from 2025-12-03: the pin was current on its branch
    # until 3.23.6 came out after it, so it is 16 days behind, not 317.
    reg = FakeRegistry(tags=["3.22.6", "3.23.0", "3.23.6"],
                       dates={D1: dt.date(2026, 9, 17), "3.23.0": dt.date(2025, 12, 3), "3.23.6": dt.date(2026, 9, 30)})
    got = tf.check_image(image_pin(repository="library/alpine", tag="3.22.6"), {"docker.io": reg}, TODAY)
    assert (got["latest"], got["newer"], got["days_behind"]) == ("3.23.6", 2, 16)


def test_days_behind_takes_the_earliest_date_after_the_pin_whatever_the_version_order(monkeypatch):
    # Version order says May first; the earliest release after the January pin is the February one.
    monkeypatch.setattr(tf, "github", lambda path: [
        {"tag_name": "v1.15.2", "published_at": "2026-01-10T00:00:00Z"},
        {"tag_name": "v1.16.0", "published_at": "2026-05-01T00:00:00Z"},
        {"tag_name": "v1.15.3", "published_at": "2025-10-01T00:00:00Z"},
        {"tag_name": "v1.17.0", "published_at": "2026-02-01T00:00:00Z"}])
    got = tf.check_release(release_pin(), TODAY)
    assert got["days_behind"] == (TODAY - dt.date(2026, 2, 1)).days


def test_days_behind_is_unknown_when_the_pin_has_no_date():
    reg = FakeRegistry(tags=["3.22.6", "3.23.6"], dates={"3.23.6": dt.date(2026, 9, 30)})
    got = tf.check_image(image_pin(repository="library/alpine", tag="3.22.6"), {"docker.io": reg}, TODAY)
    assert (got["behind"], got["days_behind"]) == (True, None)


def test_days_behind_for_a_release_counts_from_the_first_newer_release_after_the_pin(monkeypatch):
    monkeypatch.setattr(tf, "github", lambda path: [
        {"tag_name": "v1.15.2", "published_at": "2026-09-01T00:00:00Z"},
        {"tag_name": "v1.16.0", "published_at": "2026-06-01T00:00:00Z"},
        {"tag_name": "v1.16.1", "published_at": "2026-09-20T00:00:00Z"}])
    got = tf.check_release(release_pin(), TODAY)
    assert (got["latest"], got["days_behind"]) == ("1.16.1", 26)


# --- Ghidra and LIEF: a release list of their own, and the days a release has to stand in it ------------------------


def listed(upstream="NationalSecurityAgency/ghidra", version="12.2", form="Ghidra_{}_build", wait=7):
    return pins.Pin("release", upstream.split("/")[1], "containers/ghidra/tool.lock", 1, f"{upstream}@{version}", upstream=upstream, version=version,
                    release_tag=form, wait=wait, used_in=["containers/ghidra/tool.lock:1"])


def on_the_list(monkeypatch, *rows):
    """The public list: each release's tag, the day it was published, and anything else of its row."""
    answer = [{"tag_name": tag, "published_at": f"{day}T09:00:00Z" if day else None, **more} for tag, day, more in rows]
    monkeypatch.setattr(tf, "github", lambda path: answer)


OURS = ("Ghidra_12.2_build", "2026-10-01", {})


@pytest.mark.parametrize(("rows", "latest", "days"), [
    ([OURS], "12.2", 0),
    # 12.2.1 has one number more than 12.2, which is no newer version of the same shape for any other pin.
    ([OURS, ("Ghidra_12.2.1_build", "2026-10-10", {})], "12.2.1 (published 2026-10-10, old enough from 2026-10-17)", 6),
    ([OURS, ("Ghidra_12.2.1_build", "2026-10-09", {})], "12.2.1 (published 2026-10-09, old enough since 2026-10-16)", 7),
    ([("Ghidra_12.3_build", "2026-10-15", {}), ("Ghidra_12.2.1_build", "2026-10-03", {}), OURS],
     "12.3 (published 2026-10-15, old enough from 2026-10-22; 12.2.1 is old enough now)", 13),
    # An older branch's later release, a draft, one marked as a trial and a second name for our own are no newer release.
    ([OURS, ("Ghidra_12.1.5_build", "2026-10-12", {}), ("Ghidra_12.4_build", "2026-10-02", {"prerelease": True}),
      ("Ghidra_12.5_build", "2026-10-02", {"draft": True}), ("Ghidra_12.2.0_build", "2026-10-02", {})], "12.2", 0),
    # A name the form does not read, from before our own release, hides nothing.
    ([OURS, ("Ghidra_beta", "2026-09-01", {})], "12.2", 0),
], ids=["none", "six-days", "seven-days", "two", "not-newer", "old-name"])
def test_a_release_on_the_makers_own_list_is_named_with_the_day_it_is_old_enough(monkeypatch, rows, latest, days):
    # Failed before, as no check read either list and 12.2.1 could not be compared with 12.2.
    on_the_list(monkeypatch, *rows)
    got = tf.check_listed(listed(), TODAY)
    assert (got["latest"], got["days_behind"], got["behind"]) == (latest, days, latest != "12.2")


@pytest.mark.parametrize(("rows", "said"), [
    ([("Ghidra_12.2.1_build", "2026-10-10", {})], "12.2 is not among the 1 newest stable releases"),
    ([OURS, ("Ghidra-13", "2026-10-10", {})], "names a release this check cannot read"),
    ([OURS, ("Ghidra_12.2.1_build", None, {})], "gives no day for 12.2.1"),
    ([("Ghidra_12.2_build", None, {})], "gives no day for 12.2"),
    ([], "12.2 is not among the 0 newest stable releases"),
], ids=["ours-gone", "another-name", "no-day", "ours-no-day", "empty"])
def test_a_release_list_that_cannot_be_read_is_an_error_and_never_current(tmp_path, monkeypatch, rows, said):
    on_the_list(monkeypatch, *rows)
    with pytest.raises(RuntimeError, match=said):
        tf.check_listed(listed(), TODAY)
    monkeypatch.setattr(tf, "find_pins", StubPins([listed()]))
    r = tf.check(tmp_path, "grype", TODAY)
    assert any("upstream check failed" in e and said in e for e in r["errors"])


def test_the_issue_names_the_release_from_the_first_day_and_changes_once_when_it_is_old_enough(tmp_path, monkeypatch):
    on_the_list(monkeypatch, OURS, ("Ghidra_12.2.1_build", "2026-10-09", {}))
    monkeypatch.setattr(tf, "find_pins", StubPins([listed()]))
    days = [dt.date(2026, 10, day) for day in (14, 15, 16, 17)]
    reports = [tf.check(tmp_path / str(day), "grype", day) for day in days]
    assert all(r["findings"] is True and r["errors"] == [] for r in reports)
    assert [r["fingerprint"] for r in reports].count(reports[0]["fingerprint"]) == 2 and reports[2]["fingerprint"] == reports[3]["fingerprint"]
    assert reports[1]["fingerprint"] != reports[2]["fingerprint"]
    assert "| 12.2 | 12.2.1 (published 2026-10-09, old enough since 2026-10-16) | 7 | n/a | none |" in (tmp_path / "2026-10-16" / "issue.md").read_text()
    assert tf.vet(reports[2])["findings"] is True


def test_the_daily_check_finds_the_two_tools_by_their_locks_and_their_trust_rows():
    found = {p.name: p for p in tf.find_pins()[0] if p.release_tag}
    assert sorted(found) == ["LIEF", "ghidra"]
    rows = {row.tool: row for row in supply.trust_rows(REPO)}
    for name, folder, upstream in (("ghidra", "ghidra", "NationalSecurityAgency/ghidra"), ("LIEF", "re-identify", "lief-project/LIEF")):
        pin, entry = found[name], supply.read_lock(folder, REPO)
        assert (pin.kind, pin.upstream, pin.version, pin.used_in) == ("release", upstream, entry["version"], [f"{layout.place(folder)}/tool.lock:1"]) and pin.pinned
        # The days are the ones an install waits too, and the upstream is the one the lock or its trust row names.
        assert pin.wait == rows[folder].cooldown_days == 7
        named = " ".join([a["url"] for a in entry["artifacts"]] + list(rows[folder].second_source))
        assert f"github.com/{upstream}" in named, named
    # Ghidra's own address holds the very tag the form makes.
    tag = found["ghidra"].release_tag.format(found["ghidra"].version)
    assert supply.read_lock("ghidra", REPO)["artifacts"][0]["url"].startswith(f"https://github.com/NationalSecurityAgency/ghidra/releases/download/{tag}/")
    page = " ".join((REPO / "docs" / "tool-freshness.md").read_text(encoding="utf-8").split())
    assert "Ghidra and LIEF are followed by the list of releases each maker publishes on GitHub" in page


# --- builds: the image Knight ships is what gets scanned --------------------------------------------------


def script(path, body):
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return str(path)


GRYPE_OUT = json.dumps({"matches": [match("CVE-2026-5", "High", name="openssl", version="3.5.4-r0")]})


@pytest.fixture
def fakes(tmp_path):
    log = tmp_path / "calls.log"
    grype = script(tmp_path / "grype", f'echo "grype $*" >> {log}\ncase "$1" in docker:*) echo \'{GRYPE_OUT}\';; '
                                       f'*) echo \'{{"matches": []}}\';; esac\n')
    docker = script(tmp_path / "docker", f'echo "docker $*" >> {log}\n')
    broken = script(tmp_path / "docker-broken", 'echo "failed to solve: no such file" >&2\nexit 1\n')
    return {"grype": grype, "docker": docker, "broken": broken, "log": log}


def base_pin():
    return image_pin(name="guard base", file="sandbox/guard/Dockerfile", line=1, repository="library/alpine", tag="3.23.6",
                     ref=f"alpine:3.23.6@{D1}", used_in=["sandbox/guard/Dockerfile:1"], base=True)


def test_a_build_folder_is_built_and_its_image_scanned_and_its_base_is_not(tmp_path, monkeypatch, fakes):
    monkeypatch.setattr(tf, "find_pins", StubPins([base_pin(), image_pin()], builds=[("sandbox/guard", "sandbox/guard/Dockerfile")]))
    monkeypatch.setattr(tf, "Registry", FakeRegistry(tags=["3.23.6", "1.2.3"]))
    r = tf.check(tmp_path / "out", fakes["grype"], TODAY, docker=fakes["docker"])
    assert r["errors"] == []
    calls = fakes["log"].read_text().splitlines()
    assert any(c.startswith("docker build") and "-f sandbox/guard/Dockerfile" in c and c.endswith(" sandbox/guard") for c in calls)
    scanned = sorted(c.split()[1] for c in calls if c.startswith("grype"))
    assert scanned == ["docker:knight-freshness/sandbox-guard-dockerfile:check", f"registry:docker.io/example/probe@{D1}"]
    rows = {x["name"]: x for x in r["rows"]}
    built = rows["sandbox/guard image, built here"]
    assert (built["kind"], built["scanned"], [a["id"] for a in built["advisories"]]) == ("build", True, ["CVE-2026-5"])
    base = rows["guard base"]
    assert (base["scanned"], base["advisories"]) == (False, [])
    assert base["not_scanned"] == "base image: the image built from it is scanned"
    assert r["findings"] is True
    body = (tmp_path / "out" / "issue.md").read_text()
    assert "| sandbox/guard image, built here (sandbox/guard/Dockerfile) | n/a | n/a | n/a | 1 |" in body


def test_the_local_scan_record_holds_the_image_id_and_the_fixable_rows(tmp_path):
    # What `knight tools scan` keeps for one image (src/knight/imagescan.py): the same fixable rows the daily scan reports.
    out = json.dumps({"matches": [match("CVE-2026-5", "High", name="openssl", version="3.5.4-r0"),
                                  match("CVE-2026-6", "Medium"), match("CVE-2026-7", "Critical", state="not-fixed")]})
    log = tmp_path / "calls.log"
    grype = script(tmp_path / "grype", f'echo "grype $*" >> {log}\ncase "$1" in '
                                       'version) echo \'{"application": "grype", "version": "0.120.1"}\';; '
                                       'db) echo \'{"schemaVersion": "v6.1.4", "built": "2026-10-25T04:00:00Z", "valid": true}\';; '
                                       f"docker-archive:*) echo '{out}';; *) exit 3;; esac\n")
    image_id = "sha256:" + "b" * 64
    now = dt.datetime(2026, 10, 25, 8, 0, tzinfo=dt.UTC)
    r = tf.local_record("docker-archive:/scratch/image.tar", image_id, grype, now=now)
    assert r == {"image_id": image_id, "scanned": "2026-10-25T08:00:00+00:00", "grype_version": "0.120.1",
                 "db_built": "2026-10-25T04:00:00Z", "findings": tf.fixable(json.loads(out))}
    assert [f["id"] for f in r["findings"]] == ["CVE-2026-5"]
    # Each run names Knight's own config with -c after its target or subcommand (tests/test_grype_environment.py).
    calls = [re.sub(r" -c \S+/config\.yaml", "", c) for c in log.read_text().splitlines()]
    assert calls[0] == "grype docker-archive:/scratch/image.tar --only-fixed -o json -q"
    assert sorted(calls[1:]) == ["grype db status -o json", "grype version -o json"]


@pytest.mark.parametrize("db", [
    """db) echo '{"schemaVersion": "v6.1.4", "valid": true}';;""",
    """db) echo '{"schemaVersion": "v6.1.4", "built": "", "valid": true}';;""",
    """db) echo 'no database' >&2; exit 1;;""",
], ids=["no-built", "empty-built", "db-status-fails"])
def test_a_scan_whose_database_date_is_unknown_keeps_its_findings(tmp_path, db):
    # A Grype answer that names no database date is kept and marked, never dropped.
    # Failed before its fix: local_record raised, the finding was dropped, and an older record stayed on disk.
    out = json.dumps({"matches": [match("CVE-2026-5", "Critical", name="openssl", version="3.5.4-r0")]})
    grype = script(tmp_path / "grype", 'case "$1" in version) echo \'{"application": "grype", "version": "0.121.0"}\';; '
                                       f"{db} docker-archive:*) echo '{out}';; *) exit 3;; esac\n")
    now = dt.datetime(2026, 11, 15, 8, 0, tzinfo=dt.UTC)
    r = tf.local_record("docker-archive:/scratch/image.tar", "sha256:" + "b" * 64, grype, now=now)
    assert r["db_built"] is None and r["grype_version"] == "0.121.0" and r["scanned"] == now.isoformat()
    assert [(f["id"], f["severity"]) for f in r["findings"]] == [("CVE-2026-5", "Critical")]


def test_a_scan_whose_version_is_unknown_still_fails(tmp_path):
    # Pins behavior: a Grype that names no version is not the pinned one, so nothing is written.
    grype = script(tmp_path / "grype", 'case "$1" in version) echo \'{"application": "grype"}\';; '
                                       """db) echo '{"built": "2026-11-15T04:00:00Z"}';; *) echo '{"matches": []}';; esac\n""")
    with pytest.raises(ValueError, match="^grype version named no version$"):
        tf.local_record("docker-archive:/scratch/image.tar", "sha256:" + "b" * 64, grype)


def test_a_failed_build_is_an_error_row_and_its_base_is_not_scanned_instead(tmp_path, monkeypatch, fakes):
    monkeypatch.setattr(tf, "find_pins", StubPins([base_pin()], builds=[("sandbox/guard", "sandbox/guard/Dockerfile")]))
    monkeypatch.setattr(tf, "Registry", FakeRegistry(tags=["3.23.6"]))
    r = tf.check(tmp_path / "out", fakes["grype"], TODAY, docker=fakes["broken"])
    assert any("sandbox/guard/Dockerfile: build failed" in e and "failed to solve" in e for e in r["errors"])
    assert not (fakes["log"].exists() and "grype" in fakes["log"].read_text())
    built = next(x for x in r["rows"] if x["kind"] == "build")
    assert built["scanned"] is False
    did, fake = sync(monkeypatch, [issue(7)], tf.vet(r))
    assert did == "commented on #7"


def test_no_builder_on_the_machine_is_an_error(tmp_path, monkeypatch, fakes):
    monkeypatch.setattr(tf, "find_pins", StubPins([base_pin()], builds=[("sandbox/guard", "sandbox/guard/Dockerfile")]))
    monkeypatch.setattr(tf, "Registry", FakeRegistry(tags=["3.23.6"]))
    r = tf.check(tmp_path / "out", fakes["grype"], TODAY, docker=str(tmp_path / "no-docker-here"))
    assert any("sandbox/guard/Dockerfile: build failed" in e for e in r["errors"])


def test_scans_and_builds_have_their_own_time_budgets(tmp_path, monkeypatch, fakes):
    seen = []
    real = subprocess.run

    def spy(cmd, **kwargs):
        seen.append((Path(cmd[0]).name, kwargs.get("timeout")))
        return real(cmd, **kwargs)

    monkeypatch.setattr(tf.subprocess, "run", spy)
    monkeypatch.setattr(tf, "find_pins", StubPins([base_pin(), image_pin()], builds=[("sandbox/guard", "sandbox/guard/Dockerfile")]))
    monkeypatch.setattr(tf, "Registry", FakeRegistry(tags=["3.23.6", "1.2.3"]))
    tf.check(tmp_path / "out", fakes["grype"], TODAY, docker=fakes["docker"])
    assert ("docker", 900) in seen and ("grype", 420) in seen
    assert {t for name, t in seen if name == "grype"} == {420}


def test_the_lookups_and_the_scans_run_as_two_steps(tmp_path, monkeypatch, fakes):
    monkeypatch.setattr(tf, "find_pins", StubPins([image_pin()]))
    monkeypatch.setattr(tf, "Registry", FakeRegistry(tags=["1.2.3", "1.2.4"]))
    out = tmp_path / "out"
    monkeypatch.setattr(sys, "argv", ["tool_freshness.py", "lookups", "--out", str(out)])
    assert tf.main() == 0
    assert not (out / "report.json").exists()
    monkeypatch.setattr(tf, "Registry", fail)  # the scan step reads no registry API and holds no token
    monkeypatch.setenv("GITHUB_TOKEN", "must-not-reach-the-scanner")
    monkeypatch.setattr(sys, "argv", ["tool_freshness.py", "scan", "--grype", fakes["grype"], "--out", str(out)])
    assert tf.main() == 0
    r = json.loads((out / "report.json").read_text())
    assert r["errors"] == [] and r["rows"][0]["latest"] == "1.2.4" and r["rows"][0]["scanned"] is True


# --- a locked folder is staged through the verified fetch before it builds --------------------------------
#
# A folder that holds a tool.lock builds from a temporary context supply.stage makes: a copy of the folder with each
# artifact the lock names fetched from its official source and kept only once it verifies. The network is a route
# table (test_supply_fetch.FakeHTTPS), the builder a script that copies the context it was given, and the OpenPGP
# signatures are made with throwaway keys.

STAGED_TARBALL = "https://nmap.org/dist/nmap-7.993.tar.bz2"
STAGED_SIGNATURE = "https://nmap.org/dist/sigs/nmap-7.993.tar.bz2.asc"
STAGED_BODY = b"a stand-in for nmap's source tarball\n" * 32


def staged_names(tool: str) -> tuple[str, str, str]:
    """The artifact name, tarball URL and signature URL of `tool`'s staged release: an openpgp lock's file names start
    with its tool and version (supply._names_version), so a lock for another tool than nmap names files of its own."""
    name = f"{tool}-7.993.tar.bz2"
    return name, f"https://nmap.org/dist/{name}", f"https://nmap.org/dist/sigs/{name}.asc"


@pytest.fixture(scope="module")
def gpg_keys():
    if shutil.which("gpg") is None or shutil.which("gpgv") is None or shutil.which("gpgconf") is None:
        if os.environ.get("CI"):
            pytest.fail("gpg, gpgv and gpgconf are needed for the staged build tests, and CI must run them")
        pytest.skip("gpg, gpgv or gpgconf is not installed")
    made = Keys()
    yield made
    made.close()


@pytest.fixture
def routes(monkeypatch):
    table: dict = {}
    made: list = []

    def handler(context):
        made.append(FakeHTTPS(table, context))
        return made[-1]

    monkeypatch.setattr(supply, "_https_handler", handler)
    table["seen"] = made
    return table


def locked_repo(tmp_path, monkeypatch, keys, tool="nmap") -> tuple[Path, bytes]:
    """A checkout holding one locked folder, nmap, whose lock names STAGED_BODY and keys.fingerprint["a"], for `tool`,
    whose trust row pins that key, and the wrapper tree the nmap image carries (images.WRAPPED)."""
    root = tmp_path / "repo"
    shutil.copytree(REPO / "sandbox/wrapper", root / "sandbox/wrapper")
    shutil.copytree(REPO / "catalog", root / "catalog")
    (root / "containers/nmap").mkdir(parents=True)
    name, tarball, signature = staged_names(tool)
    (root / "containers/nmap" / "Dockerfile").write_text(f"FROM scratch\nCOPY artifacts/{name} /src/nmap.tar.bz2\n")
    entry = {"artifacts": [{"name": name, "sha256": hashlib.sha256(STAGED_BODY).hexdigest(),
                            "size": None, "url": tarball}],
             "folder": "nmap", "format": supply.LOCK_FORMAT, "released": "2026-10-01", "signature": signature,
             "signer": {"identity": keys.fingerprint["a"], "kind": "openpgp"}, "tier": "repo", "tool": tool,
             "version": "7.993"}
    lock = supply.canonical_lock_bytes(entry)
    (root / "containers/nmap" / supply.LOCK).write_bytes(lock)
    key = keys.public["a"]
    pinned = supply.TrustRow(tool=tool, kind="openpgp", identity=keys.fingerprint["a"], key_file="keys/nmap.asc",
                             file_sha256=hashlib.sha256(key).hexdigest(), key=key, hosts=("nmap.org",),
                             second_source=(), cooldown_days=2)
    real = supply.trust_rows
    monkeypatch.setattr(supply, "trust_rows", lambda where=None: (pinned,) if where == root else real(where))
    monkeypatch.setattr(tf, "ROOT", root)
    return root, lock


def capturing_docker(tmp_path) -> tuple[str, Path, Path]:
    """A builder that logs its arguments and copies the context it was given, the last argument, to `seen`."""
    log, seen = tmp_path / "docker.log", tmp_path / "context-seen"
    docker = script(tmp_path / "docker-capture", f'echo "docker $*" >> {log}\nfor a; do last="$a"; done\n'
                                                 f'cp -R "$last" {seen}\n')
    return docker, log, seen


def locked_build_rows(monkeypatch, folder="nmap"):
    monkeypatch.setattr(tf, "find_pins", StubPins([], builds=[(layout.place(folder), f"{layout.place(folder)}/Dockerfile")]))


def test_a_locked_folder_is_built_from_a_staged_context_with_verified_artifacts(tmp_path, monkeypatch, gpg_keys,
                                                                               routes, fakes):
    root, lock = locked_repo(tmp_path, monkeypatch, gpg_keys)
    routes[STAGED_TARBALL] = (200, {}, STAGED_BODY)
    routes[STAGED_SIGNATURE] = (200, {}, gpg_keys.sign("a", STAGED_BODY))
    docker, log, seen = capturing_docker(tmp_path)
    locked_build_rows(monkeypatch)
    r = tf.check(tmp_path / "out", fakes["grype"], TODAY, docker=docker)
    assert r["errors"] == []
    # The builder read a copy of the folder, not the folder: the copy holds the lock and the verified tarball.
    assert (seen / "artifacts" / "nmap-7.993.tar.bz2").read_bytes() == STAGED_BODY
    assert (seen / supply.LOCK).read_bytes() == lock
    assert (seen / "Dockerfile").read_text() == (root / "containers/nmap" / "Dockerfile").read_text()
    [call] = log.read_text().splitlines()
    context = call.split()[-1]
    assert Path(context) != root / "containers/nmap" and not Path(context).exists()  # the staged context is gone after the build
    assert f"-f {context}/Dockerfile" in call and "-t knight-freshness/containers-nmap-dockerfile:check" in call
    assert not (root / "containers/nmap" / "artifacts").exists()
    assert [u for h in routes["seen"] for u in h.seen] == [STAGED_SIGNATURE, STAGED_TARBALL]
    built = r["rows"][0]
    assert (built["kind"], built["scanned"], built["not_scanned"]) == ("build", True, "")
    # The scan keeps nothing in the Knight home: no artifact, no machine lock.
    assert not supply.machine_lock_path().parent.exists()


def test_a_failed_verification_is_reported_and_nothing_is_built(tmp_path, monkeypatch, gpg_keys, routes, fakes):
    root, _ = locked_repo(tmp_path, monkeypatch, gpg_keys)
    routes[STAGED_TARBALL] = (200, {}, STAGED_BODY)
    routes[STAGED_SIGNATURE] = (200, {}, gpg_keys.sign("b", STAGED_BODY))  # a good signature from another key
    docker, log, seen = capturing_docker(tmp_path)
    locked_build_rows(monkeypatch)
    r = tf.check(tmp_path / "out", fakes["grype"], TODAY, docker=docker)
    assert not log.exists() and not seen.exists()
    assert not (fakes["log"].exists() and "grype" in fakes["log"].read_text())
    [error] = [e for e in r["errors"] if e.startswith("containers/nmap/Dockerfile: ")]
    assert "fetch refused, not built" in error and "does not verify against the pinned key" in error
    built = r["rows"][0]
    assert built["scanned"] is False and built["not_scanned"].startswith("fetch refused, not built: ")
    assert "| containers/nmap image, built here (containers/nmap/Dockerfile) | n/a | n/a | n/a | not scanned: fetch refused, not built" in \
        (tmp_path / "out" / "issue.md").read_text()
    assert not (root / "containers/nmap" / "artifacts").exists()
    assert not supply.machine_lock_path().parent.exists()
    # The issue never closes over a refusal: it is an error, so the run fails and the issue says so.
    did, _ = sync(monkeypatch, [issue(7)], tf.vet(r))
    assert did == "commented on #7"


# --- the exemption: only ZAP and the Scrapling crawler pass with no pinned signer identity ---------------------
#
# Spike P3 has not confirmed what ZAP's and Scrapling's upstreams sign, so their trust rows pin no identity. The daily
# scan builds those two from the checkout folder, whose pins their locks name, and any other tool with no identity is
# refused. A refusal is an error, so the issue job fails the run and the row says why.


def issue_run(monkeypatch, tmp_path):
    """The issue job over the report the check wrote, with issue 7 open: its exit code and the gh calls it made."""
    return run_issue(monkeypatch, tmp_path, [issue(7)], json.loads((tmp_path / "out" / "report.json").read_text()))


def unsigned_repo(tmp_path, monkeypatch, tool, edit=None):
    """A checkout holding the real zap folder as folder `probe`, whose lock names `tool`, and a trust row for `tool`
    that pins no identity, as ZAP's does. `edit` changes the lock entry before it is written."""
    root = tmp_path / "repo"
    shutil.copytree(REPO / "containers/zap", root / "containers/probe")
    shutil.copytree(REPO / "catalog", root / "catalog")
    entry = supply.read_lock("zap", REPO) | {"tool": tool, "folder": "probe"}
    if edit:
        edit(entry)
    (root / "containers/probe" / supply.LOCK).write_bytes(supply.canonical_lock_bytes(entry))
    zap = {row.tool: row for row in supply.trust_rows(REPO)}["zap"]
    row = supply.TrustRow(tool=tool, kind=zap.kind, identity="", key_file="", file_sha256="", key=b"", hosts=zap.hosts,
                          second_source=zap.second_source, cooldown_days=zap.cooldown_days)
    real = supply.trust_rows
    monkeypatch.setattr(supply, "trust_rows", lambda where=None: (row,) if where == root else real(where))
    monkeypatch.setattr(tf, "ROOT", root)
    locked_build_rows(monkeypatch, "probe")
    return root


def test_the_exemption_list_holds_exactly_the_tools_agreed_by_name():
    # One list for the daily scan and knight tools install (default D-A): supply's, which the scan
    # reads, with no copy of its own. garak, mcp-scan (Snyk Agent Scan), PyRIT, invoke-atomic, smugglex and jwt_tool joined later.
    # The Web Cache Vulnerability Scanner is not among them, since Knight builds it from source
    # under the Go checksum database. Playwright joined it with its hash-only row. re-identify, ghidra, rea and zeek are held by
    # supply.ORDERED, each by its fingerprint.
    assert supply.NO_IDENTITY_EXEMPT == frozenset({"zap", "scrapling", "garak", "mcp-scan", "pyrit", "invoke-atomic",
                                                   "jwt_tool", "playwright", "smugglex", "proxy", "stealth", "graphql-cop", "sqlmap"})
    assert supply.EXEMPT_WORDS["smugglex"] == supply._NO_SIGNATURE
    assert supply.EXEMPT_WORDS["jwt_tool"] == supply._NO_SIGNATURE
    assert "web-cache-vulnerability-scanner" not in supply.EXEMPT_WORDS
    assert not hasattr(tf, "NO_IDENTITY_EXEMPT")
    # The names are the trust table's, and each names the tool a build folder answers to.
    rows = {row.tool: row for row in supply.trust_rows(REPO)}
    assert supply.NO_IDENTITY_EXEMPT <= set(rows)
    assert {folder: tool for folder, tool in supply.locked_folders(REPO).items() if tool in supply.NO_IDENTITY_EXEMPT} == \
        {"zap": "zap", "crawler": "scrapling", "garak": "garak", "agent-scan": "mcp-scan", "pyrit": "pyrit",
         "invoke-atomic": "invoke-atomic", "browser": "playwright", "smugglex": "smugglex", "proxy": "proxy", "jwt_tool": "jwt_tool",
         "stealth": "stealth", "graphql-cop": "graphql-cop", "sqlmap": "sqlmap"}


@pytest.mark.parametrize("folder", ["ghidra", "re-identify", "rea"])
def test_the_daily_scan_builds_no_tool_of_the_order_without_its_line_in_the_order(tmp_path, monkeypatch, routes, fakes, folder):
    monkeypatch.setattr(supply, "ORDERED", {})
    locked_build_rows(monkeypatch, folder)
    docker, log, _ = capturing_docker(tmp_path)
    r = tf.check(tmp_path / "out", fakes["grype"], TODAY, docker=docker)
    assert not log.exists() and [u for h in routes["seen"] for u in h.seen] == []
    [error] = [e for e in r["errors"] if e.startswith(f"{layout.place(folder)}/Dockerfile: ")]
    assert "fetch refused, not built" in error and "pins no identity" in error and not r["rows"][0]["scanned"]


@pytest.mark.parametrize("folder", ["zap", "crawler", "garak", "agent-scan", "pyrit", "invoke-atomic", "smugglex", "jwt_tool"])
def test_each_listed_tool_passes_the_scan_with_no_identity(tmp_path, monkeypatch, routes, fakes, folder):
    tool = supply.read_lock(folder, REPO)["tool"]
    assert {row.tool: row for row in supply.trust_rows(REPO)}[tool].identity == ""
    # Only a folder that takes no file from elsewhere builds as it is; the others have a test of their own below.
    assert not tf._images().stages(folder)
    locked_build_rows(monkeypatch, folder)
    docker, log, seen = capturing_docker(tmp_path)
    r = tf.check(tmp_path / "out", fakes["grype"], TODAY, docker=docker)
    assert r["errors"] == []
    # Built from the checkout folder as it is, its committed lock included, with nothing fetched on the host. The tag's
    # slug writes jwt_tool's underscore as a hyphen (build_tag).
    [call] = log.read_text().splitlines()
    assert call.endswith(f"-f {layout.place(folder)}/Dockerfile -t knight-freshness/{layout.place(folder).replace('/', '-').replace('_', '-')}-dockerfile:check {layout.place(folder)}")
    assert (seen / supply.LOCK).read_bytes() == (layout.folder(folder, REPO) / supply.LOCK).read_bytes()
    assert not (seen / "artifacts").exists()
    assert [u for h in routes["seen"] for u in h.seen] == []


def _files_under(path: Path) -> dict[str, bytes]:
    return {str(f.relative_to(path)): f.read_bytes() for f in sorted(path.rglob("*")) if f.is_file()}


def test_every_locked_folder_that_takes_the_wrapper_is_held_to_it_in_the_scan():
    # Each locked folder of images.WRAPPED is a case of the stage test below, which shows that the daily scan's context
    # holds the wrapper tree where the Dockerfile copies it. Whoever adds a locked folder to images.WRAPPED adds it to that
    # test's cases too. The set comes from images.WRAPPED alone, because images.stages also counts the folders of
    # images.STAGED. One of them, stealth, takes a file of another folder and no wrapper.
    [names] = [m.args[1] for m in test_a_freshness_stage_holds_the_wrapper_tree_at_the_path_the_dockerfile_copies.pytestmark
               if m.name == "parametrize"]
    images = tf._images()
    # The disguised crawl's folder is staged with files of its neighbour and takes no wrapper.
    assert set(names) == {folder for folder in supply.locked_folders(REPO) if folder in images.WRAPPED}
    assert all(images.stages(folder) for folder in names)


@pytest.mark.parametrize("folder", ["nmap", "naabu", "re-identify", "ghidra", "rea", "tshark", "zeek", "kubescape"])
def test_a_freshness_stage_holds_the_wrapper_tree_at_the_path_the_dockerfile_copies(tmp_path, monkeypatch, routes, fakes,
                                                                                    request, folder):
    # nmap and naabu carry the in-image wrapper (images.WRAPPED), and their Dockerfiles copy it from the context, so
    # the context supply.stage makes for the daily scan holds the wrapper tree as images._build's private copy does.
    # re-identify, ghidra and rea carry it too and pin no identity, so build_image fills a copy of the folder itself.
    text = (layout.folder(folder, REPO) / "Dockerfile").read_text()
    sources = [[w for w in line.split()[1:] if not w.startswith("--")][0] for line in text.splitlines() if line.startswith("COPY ")]
    copied = [source for source in sources if source.startswith("wrapper")]
    assert copied == ["wrapper/"], f"{folder}/Dockerfile copies the wrapper tree from {copied}"
    if folder == "nmap":
        keys = request.getfixturevalue("gpg_keys")
        root, _ = locked_repo(tmp_path, monkeypatch, keys)
        (root / "containers/nmap" / "Dockerfile").write_text(text)
        routes[STAGED_TARBALL] = (200, {}, STAGED_BODY)
        routes[STAGED_SIGNATURE] = (200, {}, keys.sign("a", STAGED_BODY))
    if folder == "tshark":
        # Its fetch reads Wireshark's signed list, which tests/test_supply_fetch.py holds; what the stage lays beside it is asked here.
        monkeypatch.setattr(supply, "_verified", lambda *_args: None)
    locked_build_rows(monkeypatch, folder)
    docker, _, seen = capturing_docker(tmp_path)
    r = tf.check(tmp_path / "out", fakes["grype"], TODAY, docker=docker)
    assert r["errors"] == []
    assert _files_under(seen / copied[0]) == _files_under(REPO / "sandbox/wrapper")
    assert (seen / "Dockerfile").read_bytes() == (layout.folder(folder, REPO) / "Dockerfile").read_bytes()
    assert not (layout.folder(folder, REPO) / "wrapper").exists(), "the copy is filled, never the checkout"
    assert (r["rows"][0]["scanned"], r["rows"][0]["not_scanned"]) == (True, "")
    code, _ = issue_run(monkeypatch, tmp_path)
    assert code == 0


def test_a_proposed_tool_the_owner_has_not_agreed_to_is_not_built_and_its_row_says_why(tmp_path, monkeypatch, routes, fakes):
    """The scan asked for no status, so it fetched and built invoke-atomic's image each night, though no call may use
    it. Now nothing is built, the row says not scanned and why, and the run stays
    green, since nothing broke."""
    calls_proposed(monkeypatch, "invoke-atomic")
    locked_build_rows(monkeypatch, "invoke-atomic")
    docker, log, seen = capturing_docker(tmp_path)
    r = tf.check(tmp_path / "out", fakes["grype"], TODAY, docker=docker)
    why = "not built: invoke-atomic is proposed in the catalog and Knight's maintainer has not agreed yet to install it"
    [row] = [row for row in r["rows"] if row["kind"] == "build"]
    assert row["not_scanned"].startswith(why) and row["scanned"] is False and r["errors"] == []
    assert not log.exists() and not seen.exists() and [u for h in routes["seen"] for u in h.seen] == []
    assert f"not scanned: {why}" in (tmp_path / "out" / "issue.md").read_text(encoding="utf-8")
    with pytest.raises(tf.NotAgreed, match="so this install refuses invoke-atomic"):
        tf.build_image("containers/invoke-atomic", "containers/invoke-atomic/Dockerfile", docker)


def test_a_proposed_tool_off_the_unsigned_list_too_is_a_quiet_row_until_its_yes_and_then_an_error(tmp_path, monkeypatch, routes, fakes):
    """A proposed tool whose trust row refuses it as well, since it is off NO_IDENTITY_EXEMPT, came as a refused fetch, an error, so the nightly run would be red until then for
    a tool nobody may use. With its yes and no way to take it, something is wrong, and the run says so loudly."""
    calls_proposed(monkeypatch, "invoke-atomic")
    monkeypatch.setattr(supply, "NO_IDENTITY_EXEMPT", supply.NO_IDENTITY_EXEMPT - {"invoke-atomic"})
    locked_build_rows(monkeypatch, "invoke-atomic")
    docker, log, _ = capturing_docker(tmp_path)
    r = tf.check(tmp_path / "out", fakes["grype"], TODAY, docker=docker)
    [row] = [row for row in r["rows"] if row["kind"] == "build"]
    assert row["not_scanned"].startswith("not built: Knight pins no identity for invoke-atomic's upstream") and r["errors"] == []
    monkeypatch.setattr(supply, "PROPOSED_AGREED", {"invoke-atomic": ("2026-12-22", "a yes in a test", "a test")})
    r = tf.check(tmp_path / "out", fakes["grype"], TODAY, docker=docker)
    [error] = [e for e in r["errors"] if e.startswith("containers/invoke-atomic/Dockerfile: ")]
    assert "fetch refused, not built" in error and "pins no identity" in error and not log.exists()


# No tool people may use slips out of the scan by the quiet road that a proposed one
# takes. The first test asks the whole real catalog, the second each tool with its trust row against it.


def _in_use() -> set[str]:
    """Each build folder the scan owes a row and a scan: every tool's the gate lets run, every image a runnable profile of a
    current tool names, and Knight's own builds behind a call."""
    listed = supply._catalog_tools(REPO)
    named = {entry["wrapper"].strip("/") for entry in listed.values() if entry["status"] in supply.RUNNABLE and entry.get("wrapper")} | set(tools.folders(REPO))
    return set(map(layout.place, named))


def _unscanned(rows: list[dict], folders: set[str]) -> set[str]:
    """The folders of `folders` with no build row, or with one that was not scanned, whatever reason it gives."""
    scanned = {row["target"]["build"][0] for row in rows if row["kind"] == "build" and row["scanned"] and not row["not_scanned"]}
    return folders - scanned


def test_every_tool_in_use_has_its_row_and_is_scanned(tmp_path, monkeypatch, routes, fakes):
    """Every image people may use is built and scanned on the real tree, and no row is quiet, since no tool with a lock is
    proposed with no yes. nmap's and tshark's fetches are stood in for, since they are the two that reach a network."""
    real = supply.stage

    def stage(folder, lock, work, *, root):
        return shutil.copytree(layout.folder(folder, root), work / folder) if folder in ("nmap", "tshark") else real(folder, lock, work, root=root)

    monkeypatch.setattr(supply, "stage", stage)
    built = pins.build_files(REPO)
    monkeypatch.setattr(tf, "find_pins", StubPins([], builds=built))
    in_use = _in_use()
    assert set(map(layout.place, ("nmap", "naabu", "zap", "zap-active", "browser", "crawler", "garak", "pyrit", "agent-scan", "guard"))) <= in_use and len(in_use) >= 20, in_use
    r = tf.check(tmp_path / "out", fakes["grype"], TODAY, docker=fakes["docker"])
    # The lab's toolchain builds on arm64 alone, so on any other machine it is left to the run there and is no quiet row.
    away = {b[0] for b in built if tf.build_platform(b[0]) not in ("", tf.HERE)}
    assert away <= {"lab/re/toolchain"}
    assert _unscanned(r["rows"], in_use | {b[0] for b in built}) - away == set()
    assert r["errors"] == [f"{folder}/Dockerfile: NOT SCANNED: it builds on {tf.build_platform(folder)} alone, and no run there scanned it" for folder in sorted(away)]
    assert {row["ref"] for row in r["rows"] if row["not_scanned"]} - {f"{folder}/Dockerfile" for folder in away} == set()
    # The check above sees a slip: a folder the scan calls quiet, and one it has no row for.
    held = supply.status_refusal
    monkeypatch.setattr(supply, "status_refusal", lambda row, root=None: "a planted slip" if row.tool == "garak" else held(row, root))
    monkeypatch.setattr(tf, "find_pins", StubPins([], builds=[b for b in built if b[0] != "containers/zap"]))
    r = tf.check(tmp_path / "out", fakes["grype"], TODAY, docker=fakes["docker"])
    assert _unscanned(r["rows"], in_use) == {"containers/garak", "containers/zap"}


def test_a_tool_in_use_that_its_trust_row_refuses_is_never_quiet(monkeypatch):
    """With the word proposed taken out of status_refusal, a current tool off the unsigned list went quiet, and no
    test was red. Each tool in use, its trust row against it; and a status nobody knows, or none, is no quiet road either."""
    listed = supply._catalog_tools(REPO)
    rows = [row for row in supply.trust_rows(REPO) if row.tool in supply.IN_HOUSE or listed[row.tool]["status"] in supply.RUNNABLE]
    assert {"nmap", "naabu", "zap", "garak", "proxy"} <= {row.tool for row in rows}
    for refused in (False, True):
        if refused:
            monkeypatch.setattr(supply, "unfetchable", lambda row: f"its row refuses {row.tool}")
        assert [row.tool for row in rows if supply.status_refusal(row, REPO) is not None] == [], refused
        for status in ("curent", "", None, "deprecated", "refused"):
            with monkeypatch.context() as other:
                other.setattr(supply, "_catalog_tools", lambda repo, status=status: listed | {"nmap": listed["nmap"] | {"status": status}, "zap": None})
                assert [row.tool for row in rows if supply.status_refusal(row, REPO) is not None] == [], (refused, status)


def test_a_current_tool_off_the_unsigned_list_is_an_error_and_not_a_quiet_row(tmp_path, monkeypatch, routes, fakes):
    monkeypatch.setattr(supply, "NO_IDENTITY_EXEMPT", supply.NO_IDENTITY_EXEMPT - {"zap"})
    locked_build_rows(monkeypatch, "zap")
    docker, log, _ = capturing_docker(tmp_path)
    r = tf.check(tmp_path / "out", fakes["grype"], TODAY, docker=docker)
    [error] = [e for e in r["errors"] if e.startswith("containers/zap/Dockerfile: ")]
    assert "fetch refused, not built" in error and "pins no identity" in error and not log.exists()


def test_a_tool_whose_status_is_misspelt_is_scanned(tmp_path, monkeypatch, routes, fakes):
    """A status of "curent" made nmap's row quiet. The install refuses such a tool and check_repo is red; the scan looks."""
    listed = supply._catalog_tools(REPO)
    monkeypatch.setattr(supply, "_catalog_tools", lambda repo: listed | {"zap": listed["zap"] | {"status": "curent"}})
    locked_build_rows(monkeypatch, "zap")
    r = tf.check(tmp_path / "out", fakes["grype"], TODAY, docker=fakes["docker"])
    assert (r["rows"][0]["scanned"], r["rows"][0]["not_scanned"], r["errors"]) == (True, "", [])


def test_a_lock_that_names_a_quiet_tool_does_not_hide_the_folder_it_lies_in(tmp_path, monkeypatch, routes, fakes):
    """The scan takes the tool's name from the folder's own lock, so a lock that named invoke-atomic, proposed then, made any
    folder a quiet row. A catalog that proposes it again stands in here."""
    calls_proposed(monkeypatch, "invoke-atomic")
    unsigned_repo(tmp_path, monkeypatch, "invoke-atomic")
    docker, log, _ = capturing_docker(tmp_path)
    r = tf.check(tmp_path / "out", fakes["grype"], TODAY, docker=docker)
    [error] = [e for e in r["errors"] if e.startswith("containers/probe/Dockerfile: ")]
    assert "fetch refused, not built: containers/probe/tool.lock names invoke-atomic, and the catalog builds no tool from containers/probe/" in error and not log.exists()


def test_a_tool_off_the_list_with_no_identity_fails_the_job(tmp_path, monkeypatch, routes, fakes):
    unsigned_repo(tmp_path, monkeypatch, "probe")
    docker, log, _ = capturing_docker(tmp_path)
    r = tf.check(tmp_path / "out", fakes["grype"], TODAY, docker=docker)
    assert not log.exists()
    assert [u for h in routes["seen"] for u in h.seen] == []
    [error] = [e for e in r["errors"] if e.startswith("containers/probe/Dockerfile: ")]
    assert "fetch refused, not built" in error and "pins no identity" in error
    assert "not one of the tools the daily scan builds without one (garak, graphql-cop, invoke-atomic, jwt_tool, mcp-scan, playwright, " \
           "proxy, pyrit, scrapling, smugglex, sqlmap, stealth, zap)" in error
    # The refused row stays loud: its own row and the list of what could not be checked both say so.
    assert r["rows"][0]["not_scanned"].startswith("fetch refused, not built: ")
    body = (tmp_path / "out" / "issue.md").read_text()
    assert "| containers/probe image, built here (containers/probe/Dockerfile) | n/a | n/a | n/a | not scanned: fetch refused, not built" in body
    assert "- containers/probe/Dockerfile: fetch refused, not built" in body
    code, fake = issue_run(monkeypatch, tmp_path)
    assert code == 1
    assert "containers/probe/Dockerfile: fetch refused, not built" in fake.calls[-1][-1]


@pytest.mark.parametrize("tool", ["zap", "scrapling"])
def test_a_listed_tool_with_an_identity_that_fails_verification_fails_the_job(tmp_path, monkeypatch, gpg_keys, routes,
                                                                              fakes, tool):
    locked_repo(tmp_path, monkeypatch, gpg_keys, tool=tool)
    _, tarball, signature = staged_names(tool)
    routes[tarball] = (200, {}, STAGED_BODY)
    routes[signature] = (200, {}, gpg_keys.sign("b", STAGED_BODY))  # a good signature from another key
    docker, log, seen = capturing_docker(tmp_path)
    locked_build_rows(monkeypatch)
    r = tf.check(tmp_path / "out", fakes["grype"], TODAY, docker=docker)
    assert not log.exists() and not seen.exists()
    [error] = [e for e in r["errors"] if e.startswith("containers/nmap/Dockerfile: ")]
    assert "fetch refused, not built" in error and "does not verify against the pinned key" in error
    code, _ = issue_run(monkeypatch, tmp_path)
    assert code == 1


def test_a_listed_tool_whose_lock_disagrees_with_its_folder_fails_the_job(tmp_path, monkeypatch, routes, fakes):
    def other_digest(entry):
        name, _, _ = entry["artifacts"][0]["ref"].partition("@")
        entry["artifacts"][0]["ref"] = f"{name}@sha256:{'0' * 64}"

    unsigned_repo(tmp_path, monkeypatch, "zap", edit=other_digest)
    docker, log, _ = capturing_docker(tmp_path)
    r = tf.check(tmp_path / "out", fakes["grype"], TODAY, docker=docker)
    assert not log.exists()
    [error] = [e for e in r["errors"] if e.startswith("containers/probe/Dockerfile: ")]
    assert "fetch refused, not built" in error and "containers/probe/tool.lock" in error
    code, _ = issue_run(monkeypatch, tmp_path)
    assert code == 1


def test_a_folder_with_no_tool_lock_builds_from_the_checkout_as_before(tmp_path, monkeypatch, fakes):
    locked_build_rows(monkeypatch, "guard")
    r = tf.check(tmp_path / "out", fakes["grype"], TODAY, docker=fakes["docker"])
    assert r["errors"] == []
    [call] = [c for c in fakes["log"].read_text().splitlines() if c.startswith("docker build")]
    assert call.endswith("-f sandbox/guard/Dockerfile -t knight-freshness/sandbox-guard-dockerfile:check sandbox/guard")


def test_a_folder_with_no_tool_lock_that_takes_a_staged_file_builds_from_a_copy_holding_it(tmp_path, monkeypatch, fakes):
    # zap-active's Dockerfile copies zap's harden.py, which the folder does not hold: the scan builds from a copy that
    # images.stage_wrapper filled, as images._build does, and never from the checkout folder.
    locked_build_rows(monkeypatch, "zap-active")
    docker, log, seen = capturing_docker(tmp_path)
    r = tf.check(tmp_path / "out", fakes["grype"], TODAY, docker=docker)
    assert r["errors"] == []
    assert (seen / "harden.py").read_bytes() == (REPO / "containers/zap" / "harden.py").read_bytes()
    assert (seen / "Dockerfile").read_bytes() == (REPO / "containers/zap-active" / "Dockerfile").read_bytes()
    assert not (REPO / "containers/zap-active" / "harden.py").exists()
    [call] = log.read_text().splitlines()
    context = call.split()[-1]
    assert Path(context) != REPO / "containers/zap-active" and not Path(context).exists()
    assert f"-f {context}/Dockerfile" in call and "-t knight-freshness/containers-zap-active-dockerfile:check" in call


def test_each_unsigned_tool_that_takes_a_file_from_elsewhere_builds_from_a_copy_holding_it(tmp_path, monkeypatch, routes, fakes):
    """A tool with a lock and no signer was built from its checkout folder, which does not hold a file it takes from another
    folder (images.STAGED) or the wrapper, so its build could only fail. It builds from a copy images.stage_wrapper
    filled, as Knight's own build does, and still fetches nothing on the host. Asked of the real tree: stealth takes browse.py."""
    rows = {row.tool: row for row in supply.trust_rows(REPO)}
    names = sorted(name for name, tool in supply.locked_folders(REPO).items()
                   if images.stages(name) and supply.exempt(rows[tool]) and supply.status_refusal(rows[tool], REPO) is None)
    assert "stealth" in names
    for name in names:
        work = tmp_path / name
        work.mkdir()
        locked_build_rows(monkeypatch, name)
        docker, log, seen = capturing_docker(work)
        r = tf.check(work / "out", fakes["grype"], TODAY, docker=docker)
        assert r["errors"] == [], name
        wanted = work / "wanted"
        shutil.copytree(layout.folder(name, REPO), wanted, symlinks=True)
        images.stage_wrapper(name, REPO, wanted)
        assert _files_under(seen) == _files_under(wanted) and _files_under(seen) != _files_under(layout.folder(name, REPO)), name
        [call] = log.read_text().splitlines()
        context = Path(call.split()[-1])
        assert context != layout.folder(name, REPO) and not context.exists() and f"-f {context}/Dockerfile" in call, name
        assert [u for h in routes["seen"] for u in h.seen] == [], name


def test_naabu_is_staged_with_its_lock_and_nothing_fetched_on_the_host(tmp_path, monkeypatch, routes, fakes):
    locked_build_rows(monkeypatch, "naabu")
    docker, log, seen = capturing_docker(tmp_path)
    r = tf.check(tmp_path / "out", fakes["grype"], TODAY, docker=docker)
    assert r["errors"] == []
    assert (seen / supply.LOCK).read_bytes() == (REPO / "containers/naabu" / supply.LOCK).read_bytes()
    assert (seen / "go.sum").read_bytes() == (REPO / "containers/naabu" / "go.sum").read_bytes()
    assert not (seen / "artifacts").exists()
    assert [u for h in routes["seen"] for u in h.seen] == []


# --- the issue job --------------------------------------------------------------------------------------


def run_issue(monkeypatch, tmp_path, issues, report_obj=None, check_result="success"):
    path = tmp_path / "report.json"
    if report_obj is not None:
        path.write_text(json.dumps(report_obj))
    fake = FakeGH(issues)
    monkeypatch.setattr(tf, "gh", fake)
    monkeypatch.setenv("RUN_URL", "https://github.com/ET-sec/knight/actions/runs/42")
    monkeypatch.setenv("CHECK_RESULT", check_result)
    monkeypatch.setattr(sys, "argv", ["tool_freshness.py", "issue", "--report", str(path)])
    return tf.main(), fake


def test_findings_with_errors_update_the_issue_and_fail_the_run(monkeypatch, tmp_path):
    code, fake = run_issue(monkeypatch, tmp_path, [issue(7)], report(BEHIND, errors=["x: scan failed: timeout"]))
    assert code == 1
    assert fake.verbs() == ["edit"]


def test_a_missing_report_says_the_check_failed_on_the_issue(monkeypatch, tmp_path):
    code, fake = run_issue(monkeypatch, tmp_path, [issue(7)])
    assert code == 1
    assert fake.verbs() == ["comment"]
    assert "https://github.com/ET-sec/knight/actions/runs/42" in fake.calls[-1][-1]
    assert "failed" in fake.calls[-1][-1]


def test_a_missing_report_with_no_open_issue_reopens_the_last_one(monkeypatch, tmp_path):
    code, fake = run_issue(monkeypatch, tmp_path, [issue(3, state="CLOSED")])
    assert code == 1
    assert fake.verbs() == ["reopen", "comment"]


def test_a_missing_report_with_no_issue_at_all_opens_one(monkeypatch, tmp_path):
    code, fake = run_issue(monkeypatch, tmp_path, [])
    assert code == 1
    assert fake.verbs() == ["create"]


def test_a_failed_check_job_is_reported_even_when_a_report_exists(monkeypatch, tmp_path):
    code, fake = run_issue(monkeypatch, tmp_path, [issue(7)], report([row()]), check_result="failure")
    assert code == 1
    assert fake.verbs() == ["comment"]


def test_a_malformed_report_is_reported_and_changes_nothing_else(monkeypatch, tmp_path):
    bad = report([row()])
    bad["fingerprint"] = "--> <img src=x>"
    code, fake = run_issue(monkeypatch, tmp_path, [issue(7)], bad)
    assert code == 1
    assert fake.verbs() == ["comment"]
    assert "<img" not in fake.calls[-1][-1]


def test_the_scan_step_stops_before_its_deadline_and_says_what_it_skipped(tmp_path, monkeypatch, fakes):
    monkeypatch.setattr(tf, "find_pins", StubPins([image_pin()], builds=[("sandbox/guard", "sandbox/guard/Dockerfile")]))
    monkeypatch.setattr(tf, "Registry", FakeRegistry(tags=["1.2.3"]))
    # Room for one scan, not for a build: the build is not started, and is an error.
    r = tf.finish(tf.scan_rows(tf.lookups(TODAY), fakes["grype"], fakes["docker"], budget=500), tmp_path)
    rows = {x["kind"]: x for x in r["rows"]}
    assert rows["image"]["scanned"] is True
    assert rows["build"]["scanned"] is False
    assert any("sandbox/guard/Dockerfile: not built or scanned: the scan step's" in e for e in r["errors"])
    assert "docker build" not in fakes["log"].read_text()
    assert (tmp_path / "report.json").exists()


def test_the_scan_budget_and_the_step_timeouts_fit_inside_the_job():
    import yaml
    wf = yaml.safe_load((REPO / ".github/workflows/tool-freshness.yml").read_text())
    check, issue_job = wf["jobs"]["check"], wf["jobs"]["issue"]
    steps = {s.get("name", ""): s for s in check["steps"]}
    scan = next(s for n, s in steps.items() if n.startswith("Build each folder"))
    assert tf.SCAN_BUDGET / 60 < scan["timeout-minutes"]
    assert sum(s.get("timeout-minutes", 0) for s in check["steps"]) < check["timeout-minutes"]
    assert all("timeout-minutes" in s for s in check["steps"] if "run" in s)
    # A cancelled or timed-out check still reaches the issue job, which treats it as a failure.
    assert issue_job["if"] == "always()"


OFF_WORDS = "switched off in this repository"
TIMER_OUT = "Its daily timer is out of the file until the maintainer puts it back"


def test_the_workflow_has_a_daily_timer_exactly_when_no_page_says_it_is_switched_off():
    # The pages say the workflow is switched off, and only the file can make that true: with a timer in it, a public
    # repository starts it every day whatever the pages say. So a timer and a page that says "switched off" never stand
    # together, and docs/tool-freshness.md says the timer is out exactly when it is.
    import yaml
    wf = yaml.safe_load((REPO / ".github/workflows/tool-freshness.yml").read_text())
    triggers = wf.get("on", wf.get(True))
    assert "workflow_dispatch" in triggers
    timer = "schedule" in triggers
    pages = [REPO / "AGENTS.md", *sorted((REPO / "docs").rglob("*.md"))]
    saying = [p.relative_to(REPO).as_posix() for p in pages if OFF_WORDS in p.read_text(encoding="utf-8")]
    page = (REPO / "docs" / "tool-freshness.md").read_text(encoding="utf-8")
    assert not (timer and saying), saying
    assert (TIMER_OUT in page) == (not timer)
    gaps = (REPO / "docs" / "engineering" / "known-gaps.md").read_text(encoding="utf-8")
    assert ("| Nobody is told when a pinned tool falls behind or a hole is found in it |" in gaps) == (not timer)


def test_a_cancelled_check_job_is_reported_on_the_issue(monkeypatch, tmp_path):
    code, fake = run_issue(monkeypatch, tmp_path, [issue(7)], report([row()]), check_result="cancelled")
    assert code == 1
    assert fake.verbs() == ["comment"]
    assert "cancelled" in fake.calls[-1][-1]


# --- OPA behind: a loud heading in the issue, and the bump is a pull request opened by hand ---------------------
#
# OPA is the gate engine, so it is kept out of auto-update. When the OPA release src/knight/opa.py
# pins is older than the latest release the daily lookup found for open-policy-agent/opa, the issue opens with a
# heading that names both versions. The latest comes from the release lookup the scan already makes; no other fetch.


def opa_row(pinned, latest):
    return row(name="opa", kind="release", ref=f"open-policy-agent/opa@{pinned}", pinned=pinned, latest=latest,
               behind=latest != pinned, days_behind=0 if latest == pinned else 4, scanned=False,
               used_in=[".github/workflows/ci.yml:28"])


def pin_opa(monkeypatch, tmp_path, version):
    """Point the scan at a stand-in for src/knight/opa.py that pins `version`."""
    source = tmp_path / "opa.py"
    source.write_text(f'"""A stand-in for src/knight/opa.py."""\nVERSION = "{version}"\nSHA256 = {{}}\n')
    monkeypatch.setattr(tf, "OPA_SOURCE", source)


OPA_HEADING = "## OPA is behind: Knight pins OPA 1.22.0 and its latest release is 1.23.1"


def test_the_opa_version_the_scan_compares_is_the_one_knight_pins():
    from knight import opa

    assert tf.OPA_SOURCE == REPO / "src" / "knight" / "opa.py"
    assert tf.opa_pinned() == opa.VERSION


def test_an_opa_release_newer_than_the_pinned_one_heads_the_issue(monkeypatch, tmp_path):
    pin_opa(monkeypatch, tmp_path, "1.22.0")
    body = tf.render(report([row(), opa_row("1.22.0", "1.23.1")]))
    lines = body.splitlines()
    # The heading is the first line of the body, above the summary and the table.
    assert lines[0] == OPA_HEADING
    assert lines[2].startswith("OPA is the gate engine, so it is kept out of auto-update.")
    assert "A bump pull request to OPA 1.23.1 is opened by hand" in lines[2]
    assert lines[4].startswith("Every pinned image and tool version in the repository")
    # The release row itself stays in the table.
    assert "| opa (.github/workflows/ci.yml:28) | 1.22.0 | 1.23.1 | 4 | n/a | none |" in body


def test_the_newest_of_two_opa_lookups_heads_the_issue(monkeypatch, tmp_path):
    # Two workflows pinning different OPA versions are two rows; the heading names the newest release either found.
    pin_opa(monkeypatch, tmp_path, "1.22.0")
    body = tf.render(report([opa_row("1.22.0", "1.23.1"), opa_row("1.21.0", "1.23.0")]))
    assert body.splitlines()[0] == OPA_HEADING
    body = tf.render(report([opa_row("1.21.0", "1.23.0"), opa_row("1.22.0", "1.23.1")]))
    assert body.splitlines()[0] == OPA_HEADING


@pytest.mark.parametrize("latest", ["1.22.0", "1.21.9", "1.23", "1.23.1-rc1"])
def test_an_opa_release_that_is_not_newer_than_the_pinned_one_adds_no_heading(monkeypatch, tmp_path, latest):
    pin_opa(monkeypatch, tmp_path, "1.22.0")
    # A newer release of any other tool is a row in the table, never the OPA heading.
    other = row(name="gitleaks", kind="release", ref="gitleaks/gitleaks@8.30.1", pinned="8.30.1", latest="8.31.0",
                behind=True)
    body = tf.render(report([other, opa_row("1.22.0", latest)]))
    assert "OPA is behind" not in body
    assert body.startswith("Every pinned image and tool version in the repository")


def test_the_daily_check_takes_the_latest_opa_from_its_release_lookup(tmp_path, monkeypatch):
    pin_opa(monkeypatch, tmp_path, "1.15.2")
    asked = []

    def releases(path):
        asked.append(path)
        return [{"tag_name": "v1.15.2", "published_at": "2026-09-01T00:00:00Z"},
                {"tag_name": "v1.16.0", "published_at": "2026-10-01T00:00:00Z"}]

    monkeypatch.setattr(tf, "github", releases)
    monkeypatch.setattr(tf, "find_pins", StubPins([release_pin()]))
    r = tf.check(tmp_path / "out", "grype", TODAY)
    body = (tmp_path / "out" / "issue.md").read_text()
    assert body.splitlines()[0] == "## OPA is behind: Knight pins OPA 1.15.2 and its latest release is 1.16.0"
    assert r["findings"] is True
    # The release lookup the scan already makes is the only request: the heading adds none.
    assert asked == ["repos/open-policy-agent/opa/releases?per_page=100&page=1"]


def test_the_issue_job_opens_the_issue_body_with_the_opa_heading(monkeypatch, tmp_path):
    pin_opa(monkeypatch, tmp_path, "1.22.0")
    code, fake = run_issue(monkeypatch, tmp_path, [issue(7)], report([row(), opa_row("1.22.0", "1.23.1")]))
    assert code == 0
    assert fake.verbs() == ["edit"]
    assert fake.calls[-1][-1].splitlines()[0] == OPA_HEADING


def test_the_issue_job_reopens_a_closed_issue_for_opa_behind(monkeypatch, tmp_path):
    pin_opa(monkeypatch, tmp_path, "1.22.0")
    code, fake = run_issue(monkeypatch, tmp_path, [issue(3, state="CLOSED")], report([opa_row("1.22.0", "1.23.1")]))
    assert code == 0
    assert fake.verbs() == ["reopen", "edit"]
    assert fake.calls[-1][-1].splitlines()[0] == OPA_HEADING


@pytest.mark.parametrize("text", [None, '"""No version here."""\n', 'VERSION = "1.22.0"\nVERSION = "1.23.1"\n',
                                  'VERSION = "latest"\n'])
def test_an_unreadable_opa_pin_is_said_on_the_issue_and_fails_the_run(monkeypatch, tmp_path, text):
    source = tmp_path / "opa.py"
    if text is not None:
        source.write_text(text)
    monkeypatch.setattr(tf, "OPA_SOURCE", source)
    code, fake = run_issue(monkeypatch, tmp_path, [issue(7)], report([opa_row("1.22.0", "1.23.1")]))
    assert code == 1
    assert fake.verbs() == ["comment"]
    assert "the OPA version Knight pins" in fake.calls[-1][-1]


# --- A stale apk pin fails the daily run, one plain line each, for x86_64 and aarch64 -----------------------
# On 2026-11-30 Alpine replaced a pinned revision and every lab job failed until a person read the log; the daily check
# read only the x86_64 index and only opened an issue row. Each test below failed before the change.

CDN = "https://dl-cdn.alpinelinux.org/alpine/v3.24"


def serve(monkeypatch, by_arch):
    """Alpine's v3.24 main and community indexes, `by_arch` mapping each architecture to its main index's packages;
    the URLs asked, in order."""
    served = {}
    for arch, packages in by_arch.items():
        served[f"{CDN}/main/{arch}/APKINDEX.tar.gz"] = apkindex(*packages)
        served[f"{CDN}/community/{arch}/APKINDEX.tar.gz"] = apkindex(("nmap", "7.99-r0"))
    asked = []

    def fake_http(url, headers=None, method="GET"):
        asked.append(url)
        return (200, {}, served[url]) if url in served else (404, {}, b"")

    monkeypatch.setattr(tf, "http", fake_http)
    return asked, served


def test_the_check_reads_each_branch_index_for_x86_64_and_aarch64_once(tmp_path, monkeypatch):
    asked, served = serve(monkeypatch, {"x86_64": [("iptables", "1.8.13-r0")], "aarch64": [("iptables", "1.8.13-r0")]})
    monkeypatch.setattr(tf, "find_pins", StubPins([], apk=[apk_pin("iptables", "1.8.13-r0", 11), apk_pin("iptables", "1.8.13-r0", 30)]))
    r = tf.finish(tf.lookups(TODAY), tmp_path)
    assert sorted(asked) == sorted(served) and len(asked) == 4
    (got,) = r["rows"]
    assert (got["latest"], got["behind"], got["stale"], r["errors"]) == ("1.8.13-r0", False, [], [])


def test_a_revision_only_the_aarch64_index_dropped_is_stale(tmp_path, monkeypatch):
    serve(monkeypatch, {"x86_64": [("iptables", "1.8.13-r0")], "aarch64": [("iptables", "1.8.13-r1")]})
    monkeypatch.setattr(tf, "find_pins", StubPins([], apk=[apk_pin("iptables", "1.8.13-r0", 11)]))
    r = tf.finish(tf.lookups(TODAY), tmp_path)
    (got,) = r["rows"]
    assert got["behind"] is True and got["latest"] == "aarch64 1.8.13-r1 (1.8.13-r0 dropped)"
    assert got["stale"] == [{"arch": "aarch64", "branch": "v3.24", "index": "1.8.13-r1"}]
    assert tf.stale_apk_lines(tf.vet(r)) == [
        "stale apk pin: iptables pinned 1.8.13-r0, Alpine v3.24 aarch64 index holds 1.8.13-r1, sandbox/guard/Dockerfile:11"]


def test_an_unreadable_aarch64_index_is_an_error_never_current(tmp_path, monkeypatch):
    serve(monkeypatch, {"x86_64": [("iptables", "1.8.13-r0")]})
    monkeypatch.setattr(tf, "find_pins", StubPins([], apk=[apk_pin("iptables", "1.8.13-r0", 11)]))
    r = tf.finish(tf.lookups(TODAY), tmp_path)
    assert r["rows"][0]["behind"] is False and r["rows"][0]["latest"] == ""
    assert any(e.startswith("iptables=1.8.13-r0: upstream check failed") and "aarch64" in e for e in r["errors"])


def stale_report(tmp_path, monkeypatch):
    serve(monkeypatch, {"x86_64": [("iptables", "1.8.13-r1")], "aarch64": [("iptables", "1.8.13-r1")]})
    monkeypatch.setattr(tf, "find_pins", StubPins([], apk=[apk_pin("iptables", "1.8.13-r0", 11), apk_pin("iptables", "1.8.13-r0", 30),
                                                          apk_pin("zlib", "1.4-r0", 12)]))
    return tf.finish(tf.lookups(TODAY), tmp_path)


def test_the_issue_job_fails_with_one_plain_line_per_stale_pin_place_and_architecture(tmp_path, monkeypatch, capsys):
    r = stale_report(tmp_path, monkeypatch)
    assert r["errors"] == [] and r["rows"][0]["latest"] == "1.8.13-r1 (1.8.13-r0 dropped)"
    code, fake = run_issue(monkeypatch, tmp_path, [], r)
    assert code == 1 and fake.verbs() == ["create"]
    out = capsys.readouterr().out.splitlines()
    want = [f"stale apk pin: {p} pinned {v}, Alpine v3.24 {a} index holds {i}, sandbox/guard/Dockerfile:{n}"
            for p, v, i, n in (("iptables", "1.8.13-r0", "1.8.13-r1", 11), ("iptables", "1.8.13-r0", "1.8.13-r1", 30),
                               ("zlib", "1.4-r0", "no such package", 12))
            for a in ("x86_64", "aarch64")]
    assert [line for line in out if line.startswith("stale apk pin:")] == want


def test_a_report_with_current_apk_pins_and_no_errors_passes(tmp_path, monkeypatch, capsys):
    serve(monkeypatch, {"x86_64": [("iptables", "1.8.13-r0")], "aarch64": [("iptables", "1.8.13-r0")]})
    monkeypatch.setattr(tf, "find_pins", StubPins([], apk=[apk_pin("iptables", "1.8.13-r0", 11)]))
    code, _ = run_issue(monkeypatch, tmp_path, [], tf.finish(tf.lookups(TODAY), tmp_path))
    assert code == 0 and "stale apk pin" not in capsys.readouterr().out


def test_a_stale_line_holds_no_markup_or_line_break_the_index_wrote(tmp_path, monkeypatch):
    r = stale_report(tmp_path, monkeypatch)
    r["rows"][0]["stale"][0]["index"] = "1.8<b>|x`y"
    (line, *_) = tf.stale_apk_lines(tf.vet(r))
    assert line == "stale apk pin: iptables pinned 1.8.13-r0, Alpine v3.24 x86_64 index holds 1.8 b x y, sandbox/guard/Dockerfile:11"


@pytest.mark.parametrize("bad", [
    lambda r: r["rows"][0].update(stale=[{"arch": "riscv64", "branch": "v3.24", "index": "1"}]),
    lambda r: r["rows"][0].update(stale=[{"arch": "x86_64", "branch": "v3.24", "index": 1}]),
    lambda r: r["rows"][0].update(stale=[{"arch": "x86_64", "index": "1"}]),
    lambda r: r["rows"][0].update(stale="x86_64"),
    lambda r: r["rows"][0].update(behind=False),
    lambda r: r["rows"].append(row(stale=[{"arch": "x86_64", "branch": "v3.24", "index": "1"}])),
    # Each clause of the check on its own.
    lambda r: r["rows"].append(row(behind=True, stale=[{"arch": "x86_64", "branch": "v3.24", "index": "1"}])),
    lambda r: r["rows"][0].update(stale=None),
    lambda r: r["rows"][0].update(stale=""),
    lambda r: r["rows"][0].update(stale=[1]),
    lambda r: r["rows"][0].update(stale=[{"arch": "x86_64", "branch": "v3.24", "index": "1", "extra": "1"}]),
    lambda r: r["rows"][0].update(stale=[{"arch": "x86_64", "branch": 1, "index": "1"}]),
])
def test_a_malformed_stale_list_is_refused_before_the_issue(tmp_path, monkeypatch, bad):
    r = stale_report(tmp_path, monkeypatch)
    bad(r)
    with pytest.raises(tf.BadReport):
        tf.vet(r)



# --- Each failed before its fix or held a guard no test held ------------------------------


@pytest.mark.parametrize("x86, arm, latest", [
    ("1.8.13-r1", "1.8.13-r2", "x86_64 1.8.13-r1, aarch64 1.8.13-r2 (1.8.13-r0 dropped)"),
    ("1.8.13-r1", None, "x86_64 1.8.13-r1, aarch64 not in the index (1.8.13-r0 dropped)"),
])
def test_two_architectures_that_disagree_are_each_named(tmp_path, monkeypatch, x86, arm, latest):
    serve(monkeypatch, {"x86_64": [("iptables", x86)], "aarch64": [("iptables", arm)] if arm else [("zlib", "1.4-r0")]})
    monkeypatch.setattr(tf, "find_pins", StubPins([], apk=[apk_pin("iptables", "1.8.13-r0", 11)]))
    (got,) = tf.finish(tf.lookups(TODAY), tmp_path)["rows"]
    assert got["latest"] == latest and [s["index"] for s in got["stale"]] == [x86, arm or ""]


def test_each_branch_is_read_from_its_own_index(tmp_path, monkeypatch):
    served = {}
    for branch, rev in (("v3.24", "1.8.13-r0"), ("v3.23", "1.8.11-r1")):
        for arch in ("x86_64", "aarch64"):
            served[f"https://dl-cdn.alpinelinux.org/alpine/{branch}/main/{arch}/APKINDEX.tar.gz"] = apkindex(("iptables", rev))
            served[f"https://dl-cdn.alpinelinux.org/alpine/{branch}/community/{arch}/APKINDEX.tar.gz"] = apkindex(("nmap", "7.99-r0"))
    asked = []
    monkeypatch.setattr(tf, "http", lambda url, headers=None, method="GET": asked.append(url) or ((200, {}, served[url]) if url in served else (404, {}, b"")))
    monkeypatch.setattr(tf, "find_pins", StubPins([], apk=[apk_pin("iptables", "1.8.13-r0", 11),
                                                          pins.ApkPin("containers/nmap/Dockerfile", 4, "iptables", "1.8.11-r1", "v3.23")]))
    r = tf.finish(tf.lookups(TODAY), tmp_path)
    assert sorted(asked) == sorted(served) and [x["behind"] for x in r["rows"]] == [False, False] and r["errors"] == []


def test_stale_lines_print_beside_errors_and_before_a_gh_failure(tmp_path, monkeypatch, capsys):
    r = stale_report(tmp_path, monkeypatch)
    r["errors"].append("x: scan failed: timeout")
    code, _ = run_issue(monkeypatch, tmp_path, [], r)
    assert code == 1 and sum(line.startswith("stale apk pin:") for line in capsys.readouterr().out.splitlines()) == 6

    def broken(*args):
        raise subprocess.CalledProcessError(1, ["gh", *args])

    monkeypatch.setattr(tf, "gh", broken)
    with pytest.raises(subprocess.CalledProcessError):
        tf.main()
    assert sum(line.startswith("stale apk pin:") for line in capsys.readouterr().out.splitlines()) == 6


def test_a_control_character_never_reaches_a_stale_line_or_the_issue(tmp_path, monkeypatch):
    r = stale_report(tmp_path, monkeypatch)
    r["rows"][0]["stale"][0]["index"] = "1.8\x1b[31m\x07\x9bx\x7f"
    (line, *_) = tf.stale_apk_lines(tf.vet(r))
    assert line == "stale apk pin: iptables pinned 1.8.13-r0, Alpine v3.24 x86_64 index holds 1.8 31m x , sandbox/guard/Dockerfile:11"
    assert tf.cell("a\x00b\x1bc\x85d") == "a b c d"


# --- An image that builds on arm64 alone is scanned on an arm64 runner -------------
# A folder names its one platform in a file of its own, `platform`; the check job leaves such a folder to the run on a
# runner of that platform, and the issue joins that run's rows to its report. A row no run scanned is `NOT SCANNED`,
# never clean. Each test below failed before that change: the script read no platform file and joined no report.

ARM = "lab/re/toolchain/Dockerfile"
NOT_SCANNED_ARM = f"{ARM}: NOT SCANNED: it builds on linux/arm64 alone, and no run there scanned it"
ADVISORY = {"id": "CVE-2026-5", "severity": "High", "url": "https://example.com/CVE-2026-5"}


def arm_row(**over):
    return row(name="lab/re/toolchain image, built on linux/arm64", kind="build", ref=ARM, pinned="n/a", latest="n/a",
               days_behind=None, used_in=[ARM], scanned=False, platform="linux/arm64") | over


@pytest.mark.parametrize(("text", "said"), [
    ("linux/riscv64\n", "names 'linux/riscv64'"), ("linux/arm64", "names 'linux/arm64'"),
    ("linux/arm64\nlinux/amd64\n", "names 'linux/arm64\\nlinux/amd64'"), (" linux/arm64\n", "names 'linux/arm64'"),
])
def test_a_folder_names_its_one_platform_in_a_file_of_its_own(tmp_path, text, said):
    (tmp_path / "box").mkdir()
    assert tf.build_platform("box", tmp_path) == ""
    (tmp_path / "box" / "platform").write_text("linux/arm64\n")
    assert tf.build_platform("box", tmp_path) == "linux/arm64"
    (tmp_path / "box" / "platform").write_text(text)
    with pytest.raises(ValueError, match=re.escape(f"box/platform {said}; it is one line, one of linux/amd64, linux/arm64")):
        tf.build_platform("box", tmp_path)
    (tmp_path / "box" / "platform").unlink()
    (tmp_path / "box" / "platform").symlink_to(tmp_path / "elsewhere")
    with pytest.raises(ValueError, match=r"^box/platform is a symbolic link"):
        tf.build_platform("box", tmp_path)
    # lab/re/toolchain, whose six hashes were shown on arm64 alone, names that platform.
    assert tf.build_platform("lab/re/toolchain") == "linux/arm64"


def test_the_check_job_leaves_a_folder_that_names_arm64_to_that_run_and_alone_it_reads_not_scanned(tmp_path, monkeypatch, fakes):
    monkeypatch.setattr(tf, "find_pins", StubPins([base_pin(), image_pin()],
                                                  builds=[("guard", "sandbox/guard/Dockerfile"), ("lab/re/toolchain", ARM)]))
    monkeypatch.setattr(tf, "Registry", FakeRegistry(tags=["3.23.6", "1.2.3"]))
    r = tf.check(tmp_path / "out", fakes["grype"], TODAY, docker=fakes["docker"])
    builds = [c for c in fakes["log"].read_text().splitlines() if c.startswith("docker build")]
    assert len(builds) == 1 and "-f sandbox/guard/Dockerfile" in builds[0] and "--platform" not in builds[0]
    (arm,) = [x for x in r["rows"] if x["ref"] == ARM]
    assert (arm["platform"], arm["target"], arm["scanned"]) == ("linux/arm64", None, False)
    assert r["errors"] == [NOT_SCANNED_ARM]


def test_the_arm64_run_builds_and_scans_only_the_folders_that_name_it(tmp_path, monkeypatch, fakes):
    monkeypatch.setattr(tf, "find_pins", StubPins([base_pin()], builds=[("guard", "sandbox/guard/Dockerfile"), ("lab/re/toolchain", ARM)]))
    r = tf.finish(tf.scan_rows(tf.platform_rows(TODAY, "linux/arm64"), fakes["grype"], fakes["docker"]), tmp_path / "arm")
    calls = fakes["log"].read_text().splitlines()
    assert [c for c in calls if c.startswith("docker build")] == [
        "docker build -q --platform linux/arm64 -f lab/re/toolchain/Dockerfile -t knight-freshness/lab-re-toolchain-dockerfile:check "
        "lab/re/toolchain"]
    assert [c.split()[1] for c in calls if c.startswith("grype")] == ["docker:knight-freshness/lab-re-toolchain-dockerfile:check"]
    (arm,) = r["rows"]
    assert (arm["ref"], arm["scanned"], [a["id"] for a in arm["advisories"]]) == (ARM, True, ["CVE-2026-5"])
    assert r["errors"] == [] and r["unpinned"] == []


def test_the_issue_joins_the_arm64_rows_and_a_run_that_gave_none_leaves_them_not_scanned():
    mine = tf.vet(report([row(), arm_row()]))
    assert NOT_SCANNED_ARM in mine["errors"]
    joined = tf.vet(tf.join_platform(mine, tf.vet(report([arm_row(scanned=True, advisories=[ADVISORY])])), "linux/arm64"))
    (arm,) = [r for r in joined["rows"] if r["ref"] == ARM]
    assert (arm["scanned"], arm["advisories"], joined["errors"], joined["findings"]) == (True, [ADVISORY], [], False)
    # No report, a report without the row, or one whose row only says why it was not scanned: never clean.
    for other, why in ((None, "the check-arm64 job ended with failure"), (tf.vet(report([])), ""),
                       (tf.vet(report([arm_row(not_scanned="the scan step's budget ran out")])), "")):
        joined = tf.vet(tf.join_platform(mine, other, "linux/arm64", why))
        assert NOT_SCANNED_ARM in joined["errors"] and joined["errors"].count(NOT_SCANNED_ARM) == 1, joined["errors"]
        assert other is not None or f"the linux/arm64 run gave no report: {why}" in joined["errors"]
        assert not [r for r in joined["rows"] if r["ref"] == ARM][0]["scanned"]


@pytest.mark.parametrize("bad", [row(platform="linux/s390x"), row(platform="linux/arm64"), arm_row(platform=7)])
def test_a_row_names_a_known_platform_and_only_a_build_row_names_one(bad):
    with pytest.raises(tf.BadReport, match=r"a platform is one of linux/amd64, linux/arm64, and only a build row names one"):
        tf.vet(report([bad]))


def run_joined_issue(monkeypatch, tmp_path, theirs, arm_result="success"):
    """The issue step with the check job's report holding one arm64 row, and the arm64 run's report `theirs`, or none."""
    (tmp_path / "report.json").write_text(json.dumps(report([row(), arm_row()])))
    (tmp_path / "arm").mkdir()
    if theirs is not None:
        (tmp_path / "arm" / "report.json").write_text(json.dumps(theirs))
    fake = FakeGH([issue(7)])
    monkeypatch.setattr(tf, "gh", fake)
    monkeypatch.setenv("RUN_URL", "https://github.com/example/knight/actions/runs/42")
    monkeypatch.setenv("CHECK_RESULT", "success")
    monkeypatch.setenv("CHECK_ARM64_RESULT", arm_result)
    monkeypatch.setattr(sys, "argv", ["tool_freshness.py", "issue", "--report", str(tmp_path / "report.json"),
                                      "--arm64-report", str(tmp_path / "arm" / "report.json")])
    return tf.main(), fake


@pytest.mark.parametrize(("theirs", "arm_result", "said"), [
    (None, "success", "the linux/arm64 run gave no report: "),
    (report([arm_row(scanned=True)]), "failure", "the linux/arm64 run gave no report: the check-arm64 job ended with failure"),
    (report([arm_row(scanned=True)]), "cancelled", "the check-arm64 job ended with cancelled"),
], ids=["missing", "failed", "cancelled"])
def test_the_issue_step_fails_and_says_not_scanned_while_the_arm64_run_gave_no_result(monkeypatch, tmp_path, theirs, arm_result, said):
    code, fake = run_joined_issue(monkeypatch, tmp_path, theirs, arm_result)
    sent = "\n".join(str(c) for c in fake.calls)
    assert code == 1 and NOT_SCANNED_ARM in sent and said in sent, sent


def test_the_issue_step_takes_the_arm64_rows_and_reads_clean_once_they_are_scanned(monkeypatch, tmp_path):
    code, fake = run_joined_issue(monkeypatch, tmp_path, report([arm_row(scanned=True)]))
    assert code == 0 and "NOT SCANNED" not in "\n".join(str(c) for c in fake.calls)


# --- one frozen image is scanned every day, and what is found there is printed under
# Frozen and keeps no issue open. Each test below failed before that change, its advisories counted like any other's, but
# for the two that say so: they hold what the change must leave alone.


def test_the_frozen_list_holds_the_lab_toolchain_alone():
    import yaml
    assert list(tf.FROZEN) == [ARM]
    assert tf.FROZEN[ARM][0] == hashlib.sha256((REPO / ARM).read_bytes()).hexdigest(), (
        f"{ARM} is another file than the frozen one, so its flaws count again: write the new sum in FROZEN only when a person "
        "has decided that the new file is frozen too")
    # Why it may stay as it is: lab/re/build.sh runs it with no network, and no workflow runs it, by whatever command or by
    # a live test that does. The daily scan builds the image and never runs it, and finds the folder by itself.

    def texts(node):
        return [t for v in (node.values() if isinstance(node, dict) else node) for t in texts(v)] if isinstance(node, (dict, list)) else [str(node)]
    assert "--network none" in (REPO / "lab/re/build.sh").read_text()
    workflows = sorted((REPO / ".github/workflows").glob("*.y*ml"))
    assert workflows and not [w.name for w in workflows if re.search(r"lab/re\b|live/test_lab_re", "\n".join(texts(yaml.safe_load(w.read_text()))))]


def test_the_toolchains_base_has_a_dated_name_the_daily_lookup_can_compare():
    # Failed before: trixie-slim holds no number, so the lookup called it an error and every daily run would have been red.
    (tag,) = re.findall(r"^FROM debian:([^@\s]+)@sha256:[0-9a-f]{64}$", (REPO / ARM).read_text(), re.MULTILINE)
    number = re.fullmatch(r"trixie-(\d{8})-slim", tag)[1]
    later = f"trixie-{int(number) + 1}-slim"
    assert tf.newer_tags(tag, ["trixie-slim", "trixie-20200101-slim", "trixie-99999999", "bookworm-99999999-slim", later]) == [later]


@pytest.mark.parametrize("change", ["a byte more", "no file"])
def test_a_changed_toolchain_file_is_not_frozen_and_its_flaws_count(tmp_path, monkeypatch, change):
    # The owner froze the file as it is, and a package added to it would have been frozen from its first day.
    r = report([row(), arm_row(scanned=True, advisories=[ADVISORY])])
    assert tf.vet(r)["findings"] is False
    shutil.copytree(REPO / "lab/re/toolchain", tmp_path / "lab/re/toolchain")
    monkeypatch.setattr(tf, "ROOT", tmp_path)
    assert tf.vet(r)["findings"] is False
    if change == "no file":
        (tmp_path / ARM).unlink()
    else:
        with (tmp_path / ARM).open("a") as f:
            f.write("\n")
    vetted = tf.vet(r)
    assert vetted["findings"] is True and "### Frozen" not in tf.render(vetted) and tf.frozen_lines(vetted) == []


def test_a_flaw_in_the_frozen_image_is_printed_under_frozen_and_the_issue_closes(monkeypatch, tmp_path, capsys):
    many = [ADVISORY | {"id": f"CVE-2026-{n}"} for n in range(100, 120)]
    code, fake = run_joined_issue(monkeypatch, tmp_path, report([arm_row(scanned=True, advisories=many)]))
    out = capsys.readouterr().out
    assert code == 0 and [c[:2] for c in fake.calls if c[1] != "list"] == [("issue", "comment"), ("issue", "close")]
    said = next(str(c) for c in fake.calls if c[1] == "comment")
    for text in (out, said):  # every id each day, in the log and in the closing comment: no cap hides one
        assert "Frozen" in text and ARM in text and all(a["id"] in text for a in many), text


def test_the_issue_body_lists_the_frozen_image_under_its_own_heading_and_never_in_the_table():
    r = tf.vet(report([row(behind=True, latest="9.9.9"), arm_row(scanned=True, advisories=[ADVISORY])]))
    table, frozen = tf.render(r).split("\n### Frozen\n")
    assert ARM not in table and ARM in frozen and "CVE-2026-5" in frozen and tf.FROZEN[ARM][1] in frozen
    # The fingerprint follows it, so an open issue is written again when the frozen image's findings move.
    clean = tf.vet(report([row(behind=True, latest="9.9.9"), arm_row(scanned=True)]))
    assert r["findings"] and clean["fingerprint"] != r["fingerprint"] and "none" in tf.render(clean).split("### Frozen")[1]


@pytest.mark.parametrize("found", [
    row(advisories=[ADVISORY]),  # an image that runs as it is
    row(kind="build", ref="sandbox/guard/Dockerfile", latest="n/a", days_behind=None, scanned=True, advisories=[ADVISORY]),
    row(ref=ARM, advisories=[ADVISORY]),  # its name on a row that is no build
    arm_row(platform="", scanned=True, advisories=[ADVISORY]),  # built where its hashes were never shown
    arm_row(problem="lab/re/toolchain/platform is a symbolic link", scanned=True),
    row(ref="debian:trixie-20261123-slim@" + D1, behind=True, latest="trixie-20261207-slim"),  # its base, behind
], ids=["an image", "another folder", "no build", "another platform", "a problem", "its base"])
def test_everything_but_the_frozen_images_own_flaws_counts_as_before(found, tmp_path):
    # A guard: it passed before the change too.
    assert tf.vet(report([row(), found]))["findings"] is True
    assert tf.finish(report([row(), found]), tmp_path)["findings"] is True


def test_a_frozen_image_no_run_scanned_still_fails_the_run(monkeypatch, tmp_path):
    # A guard: it passed before the change too.
    code, fake = run_joined_issue(monkeypatch, tmp_path, report([arm_row(not_scanned="frozen")]))
    assert code == 1 and NOT_SCANNED_ARM in "\n".join(str(c) for c in fake.calls)


def test_the_arm64_check_runs_on_an_arm64_runner_and_the_issue_joins_it():
    import yaml
    wf = yaml.safe_load((REPO / ".github/workflows/tool-freshness.yml").read_text())
    arm, issue_job = wf["jobs"]["check-arm64"], wf["jobs"]["issue"]
    assert arm["runs-on"] == "ubuntu-24.04-arm" and arm["permissions"] == {"contents": "read"}
    steps = {s.get("name", ""): s for s in arm["steps"]}
    scan = next(s for n, s in steps.items() if n.startswith("Build each folder that names linux/arm64"))
    assert "python scripts/tool_freshness.py scan --platform linux/arm64 --grype ./grype --out freshness-arm64" in scan["run"]
    assert "GITHUB_TOKEN" not in str(arm)
    assert sum(s.get("timeout-minutes", 0) for s in arm["steps"]) < arm["timeout-minutes"]
    assert all("timeout-minutes" in s for s in arm["steps"] if "run" in s)
    upload = next(s for s in arm["steps"] if str(s.get("uses", "")).startswith("actions/upload-artifact@"))
    assert upload["with"]["name"] == "freshness-arm64" and upload["with"]["if-no-files-found"] == "error"
    # The issue job waits for both, runs whatever they ended in, and joins the arm64 report by name.
    assert issue_job["needs"] == ["check", "check-arm64"] and issue_job["if"] == "always()"
    final = issue_job["steps"][-1]
    assert final["env"]["CHECK_ARM64_RESULT"] == "${{ needs.check-arm64.result }}"
    assert final["run"].endswith("--report freshness/report.json --arm64-report freshness-arm64/report.json")
