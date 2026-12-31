"""The trust root table, config/supply/trust.yaml: how each third-party tool's upstream signs, read from the checkout only.

Each row names a tool Knight builds from a third-party upstream, what that upstream signs (`kind`), the key or identity
Knight pins for it, the only HTTPS hosts a fetch for it may reach, and a second source where the upstream signs nothing
Knight can check. OPA has no row: it is the gate's judge, pinned in src/knight/opa.py, and moves only with a Knight
release.
"""

import datetime
import hashlib
import os
import shutil
import socket
import urllib.request
from pathlib import Path

import pytest
import yaml

from knight import layout, supply, tools

REPO = Path(__file__).resolve().parents[1]
# The Nmap Project Signing Key, as nmap.org's install guide names it (https://nmap.org/book/install.html#inst-integrity).
NMAP_FINGERPRINT = "436D66AB9A798425FDA0E3F801AF9F036B9355D0"
UNSIGNED_ROW = {"tool": "playwright", "kind": "none", "identity": "", "key_file": "", "file_sha256": "", "hosts": [],
                "second_source": ["a second source"], "cooldown_days": 7}


class Table:
    """A copy of config/supply under a root of its own, edited row by row."""

    def __init__(self, root: Path):
        self.root = root
        self.folder = root / "config" / "supply"
        shutil.copytree(REPO / "config" / "supply", self.folder)

    def edit(self, tool: str, **changes):
        doc = yaml.safe_load((self.folder / "trust.yaml").read_text(encoding="utf-8"))
        [row] = [r for r in doc["rows"] if r["tool"] == tool]
        row.update(changes)
        self.write(doc)

    def add(self, row: dict):
        doc = yaml.safe_load((self.folder / "trust.yaml").read_text(encoding="utf-8"))
        doc["rows"].append(row)
        self.write(doc)

    def write(self, doc: dict):
        (self.folder / "trust.yaml").write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")

    def problems(self) -> list[str]:
        found = supply.problems(self.root)
        if found:
            with pytest.raises(supply.TrustRootError):
                supply.trust_rows(self.root)
        return found


@pytest.fixture
def table(tmp_path):
    return Table(tmp_path)


def test_the_trust_table_in_the_checkout_has_no_problem():
    assert supply.problems() == []
    assert [row.tool for row in supply.trust_rows()] == ["nmap", "naabu", "zap", "scrapling", "garak", "mcp-scan",
                                                               "pyrit", "re-identify", "ghidra", "rea", "invoke-atomic", "kubescape", "nuclei", "metasploit", "jwt_tool", "smugglex", "web-cache-vulnerability-scanner", "subfinder", "s3scanner", "dnsx", "ffuf", "grpcurl",
                                                               "playwright", "stealth", "proxy", "tshark", "zeek", "graphql-cop", "sqlmap"]


def test_every_third_party_build_folder_has_a_trust_row():
    rows = {row.tool: row for row in supply.trust_rows()}
    catalog = tools.rows()
    # nmap-scripts builds nothing of its own: it runs in nmap's image, which nmap's row holds.
    assert [r["builds"] for r in catalog if r["tool"] == "nmap-scripts"] == [r["builds"] for r in catalog if r["tool"] == "nmap"]
    built = {r["tool"] for r in catalog if r["origin"] == "third_party" and r["status"] == "current" and r["builds"]} - {"nmap-scripts"}
    # invoke-atomic joins, which made it current; its row is kind none.
    # nuclei joins, whose profiles build from its folder.
    # jwt_tool joins; its row is kind none too.
    assert built == {"nmap", "naabu", "zap", "scrapling", "garak", "mcp-scan", "pyrit", "playwright", "smugglex",
                     "stealth", "web-cache-vulnerability-scanner", "invoke-atomic", "nuclei", "jwt_tool", "tshark", "zeek", "kubescape", "re-identify", "ghidra", "rea", "subfinder", "s3scanner", "dnsx", "ffuf", "grpcurl", "graphql-cop", "sqlmap"}
    assert built <= set(rows)
    assert not {r["tool"] for r in catalog if r["origin"] != "third_party"} & set(rows)
    # The defaults spike P3 confirms or replaces (plan, Stop and ask 3).
    assert {tool: row.kind for tool, row in rows.items()} == {
        "nmap": "openpgp", "naabu": "gosumdb", "zap": "registry_digest", "scrapling": "pypi_hash", "garak": "pypi_hash",
        "mcp-scan": "pypi_hash", "pyrit": "pypi_hash", "re-identify": "pypi_hash", "ghidra": "none", "rea": "npm_lock", "invoke-atomic": "none", "kubescape": "gosumdb", "graphql-cop": "none", "sqlmap": "none",
        "nuclei": "gosumdb", "metasploit": "registry_digest", "jwt_tool": "none", "smugglex": "none",
        "web-cache-vulnerability-scanner": "gosumdb", "s3scanner": "gosumdb", "dnsx": "gosumdb", "ffuf": "gosumdb",
        "grpcurl": "gosumdb", "subfinder": "gosumdb",
        "playwright": "pypi_hash",
        # The disguised crawl's image.
        "stealth": "pypi_hash",
        # Knight's own recording relay, no catalog tool (supply.IN_HOUSE, 17B's W1a), for h11, its one package.
        "proxy": "pypi_hash", "tshark": "openpgp_list", "zeek": "registry_digest"}
    # metasploit has its row and its build folder, and no profile builds from it yet, so the catalog lists none.
    assert set(rows) - built - {"metasploit"} == set(supply.IN_HOUSE)
    assert rows["nmap"].hosts == ("nmap.org",)
    assert rows["tshark"].hosts == ("www.wireshark.org",)
    assert rows["zeek"].hosts == ("registry-1.docker.io", "snapshot.debian.org")
    assert rows["naabu"].hosts == ("proxy.golang.org", "sum.golang.org")
    assert rows["zap"].hosts == ("ghcr.io",)
    assert rows["scrapling"].hosts == ("pypi.org", "files.pythonhosted.org")
    assert rows["playwright"].hosts == ("pypi.org", "files.pythonhosted.org")


def test_a_garak_trust_row_is_present_and_names_its_identity_or_its_exemption():
    # PyPI publishes no attestation for garak's release (checked 2026-11-09), so its row pins
    # the wheel hash only and garak joins the tools exempt by name, with the dated comment that says why.
    [row] = [row for row in supply.trust_rows() if row.tool == "garak"]
    assert (row.kind, row.identity, row.key_file, row.file_sha256) == ("pypi_hash", "", "", "")
    # PyTorch's CPU build, the one requirement PyPI does not serve, comes from its own host.
    assert row.hosts == ("pypi.org", "files.pythonhosted.org", "download.pytorch.org") and row.cooldown_days == 7
    assert row.second_source and "github.com/NVIDIA/garak" in " ".join(row.second_source)
    assert "garak" in supply.NO_IDENTITY_EXEMPT
    lines = (REPO / "src" / "knight" / "supply.py").read_text(encoding="utf-8").splitlines()
    at = [n for n, line in enumerate(lines) if line.startswith("NO_IDENTITY_EXEMPT = ")][0]
    start = at
    while lines[start - 1].startswith("# "):
        start -= 1
    comment = " ".join(line.removeprefix("# ") for line in lines[start:at])
    for named in ("2026-11-09", "garak", "attestation", "requirements.txt", "hash"):
        assert named in comment, named


def test_an_mcp_scan_trust_row_pins_the_wheel_hash_with_its_exemption():
    # PyPI publishes no attestation for snyk-agent-scan 0.7.4 (checked 2026-12-22), so
    # mcp-scan's row pins the wheel hash only, from PyPI's two hosts, and mcp-scan joins the tools exempt by name.
    [row] = [row for row in supply.trust_rows() if row.tool == "mcp-scan"]
    assert (row.kind, row.identity, row.key_file, row.file_sha256) == ("pypi_hash", "", "", "")
    assert row.hosts == ("pypi.org", "files.pythonhosted.org") and row.cooldown_days == 7
    assert row.second_source and "github.com/snyk/agent-scan" in " ".join(row.second_source)
    assert "mcp-scan" in supply.NO_IDENTITY_EXEMPT
    text = (REPO / "config" / "supply" / "trust.yaml").read_text(encoding="utf-8")
    # The dated comment sits right above the row, after garak's.
    block = text[text.index("github.com/NVIDIA/garak"):text.index("  - tool: mcp-scan")]
    for named in ("Checked 2026-12-22", "attestation", "0.7.4"):
        assert named in block, named


def test_a_re_identify_trust_row_pins_the_wheel_hash_with_its_exemption():
    # Nothing LIEF 1.0.0 publishes signs a wheel (checked 2026-12-06), so
    # re-identify's row pins the wheel hashes only, from PyPI's two hosts, and supply.ORDERED holds it by them.
    # LIEF signs its source tag alone; the row names that tag as its second source, and it covers no wheel.
    fingerprint = "15E3463748FE6F81D8EEB0CE1CD1ECEDEF86C95E"
    [row] = [row for row in supply.trust_rows() if row.tool == "re-identify"]
    assert (row.kind, row.identity, row.key_file, row.file_sha256) == ("pypi_hash", "", "", "")
    assert row.hosts == ("pypi.org", "files.pythonhosted.org") and row.cooldown_days == 7
    [second] = row.second_source
    assert "github.com/lief-project/LIEF" in second and fingerprint in second
    assert "re-identify" not in supply.NO_IDENTITY_EXEMPT and supply.exempt(row) and supply.unfetchable(row) is None
    assert supply.ORDERED["re-identify"] == supply.fingerprint(layout.folder("re-identify", REPO), supply.read_lock("re-identify"))
    lines = (REPO / "src" / "knight" / "supply.py").read_text(encoding="utf-8").splitlines()
    at = [n for n, line in enumerate(lines) if line.startswith("NO_IDENTITY_EXEMPT = ")][0]
    start = at
    while lines[start - 1].startswith("# "):
        start -= 1
    comment = " ".join(line.removeprefix("# ") for line in lines[start:at])
    for named in ("re-identify is held by ORDERED", "checked on 2026-12-06", "provenance address answered 404", "no artifact attestation",
                  "no signature", fingerprint, "covers no wheel", "containers/re-identify/requirements.txt",
                  "Read again on 2026-12-22", "none of the 77 files", "declares no dependency", "holds no capa",
                  "None of the three is on this set", "by the maintainer's order of 2026-12-27"):
        assert named in comment, named
    text = (REPO / "config" / "supply" / "trust.yaml").read_text(encoding="utf-8")
    # The dated comment sits right above the row, after PyRIT's.
    block = text[text.index("github.com/microsoft/PyRIT"):text.index("  - tool: re-identify")]
    for named in ("and again 2026-12-06 and 2026-12-22", "attestation", "1.0.0", fingerprint, "covers no wheel",
                  "the only package", "by the maintainer's order of 2026-12-27: supply.ORDERED holds it"):
        assert named in block, named


def test_a_tshark_trust_row_pins_the_key_that_signs_wiresharks_hash_list_and_needs_no_exemption():
    # Wireshark signs one list of each release's file hashes and no file, so its row is openpgp_list, with
    # the release key's fingerprint and file pinned as nmap's are, and tshark joins no exempt list.
    [row] = [row for row in supply.trust_rows() if row.tool == "tshark"]
    assert (row.kind, row.identity, row.key_file) == ("openpgp_list", "5A5ADBA7DBEA6C3F87224F1982244A78E6FEAEEA", "keys/wireshark.asc")
    assert row.key.startswith(supply.ARMOR_BEGIN) and row.cooldown_days == 2 and "tshark" not in supply.NO_IDENTITY_EXEMPT
    # Its name on the list of this way of trust is what lets it in, and it is the one name there.
    assert supply.SIGNED_LIST_AGREED == frozenset({"tshark"}) and supply.unfetchable(row) is None
    lock = supply.read_lock("tshark", REPO)
    assert lock["signature"].endswith(f"/SIGNATURES-{lock['version']}.txt") and lock["artifacts"][0]["name"] == f"wireshark-{lock['version']}.tar.xz"
    assert supply.pin_problems(REPO / "containers/tshark", lock, row) == []


def test_a_zeek_trust_row_pins_its_image_by_digest_and_its_line_holds_that_digest():
    """Zeek signs its source archive and no image, so its row is registry_digest with no identity, as ZAP's
    is, with a second registry named and a 7 day cooldown. zeek is not on the exempt list: its line in
    supply.ORDERED holds the digest its lock names and the SHA-256 of each Debian package beside it, and nothing else gets in by it."""
    [row] = [row for row in supply.trust_rows() if row.tool == "zeek"]
    assert (row.kind, row.identity, row.key_file, row.file_sha256, row.cooldown_days) == ("registry_digest", "", "", "", 7)
    assert row.hosts == ("registry-1.docker.io", "snapshot.debian.org")
    assert "Amazon's public registry" in row.second_source[0] and "Debian's signed package lists" in row.second_source[1]
    assert "zeek" not in supply.NO_IDENTITY_EXEMPT and supply.exempt(row) and supply.unfetchable(row) is None
    lock = supply.read_lock("zeek", REPO)
    artifact, *packages = lock["artifacts"]
    assert artifact["name"] == "image" and artifact["ref"].startswith(f"zeek/zeek:{lock['version']}@sha256:")
    assert supply.pin_problems(REPO / "containers/zeek", lock, row) == []
    # The newest of what the lock names, a Debian package of 2026-12-15, came out at least the cooldown before it was pinned.
    assert datetime.date.fromisoformat(lock["released"]) == datetime.date(2026, 12, 15) <= datetime.date(2026, 12, 31) - datetime.timedelta(days=row.cooldown_days)
    assert supply.ORDERED["zeek"] == supply.fingerprint(REPO / "containers/zeek", lock) == ", ".join([*sorted(p["sha256"] for p in packages), artifact["ref"].rpartition("@")[2]])
    assert len(packages) == 8
    # The row's comment says which part of it nobody has checked.
    text = (REPO / "config" / "supply" / "trust.yaml").read_text(encoding="utf-8")
    comment = " ".join(text[text.index("  # Zeek's image"):text.index("  - tool: zeek")].replace("  #", " ").split())
    for named in ("supply.ORDERED holds zeek by its fingerprint, that digest and those eight hashes, by the maintainer's order of 2026-12-27; the eight hashes were added on 2026-12-31", "scripts/check_images_arch.py",
                  "public.ecr.aws/zeek/zeek, was not read by Knight and is to be checked"):
        assert named in comment, named


def test_the_exempt_set_holds_exactly_the_tools_the_plan_names():
    # A pin, so the set cannot grow by accident: ZAP, the Scrapling crawler and garak,
    # mcp-scan, Snyk Agent Scan, on garak's conditions, and PyRIT on the same conditions,
    # invoke-atomic, whose upstreams publish no signature Knight can check,
    # Playwright with its hash-only row, smugglex, whose upstream
    # publishes a .sha256 file and no signature, and jwt_tool, whose upstream publishes no
    # signature Knight can check. The Web Cache Vulnerability Scanner was on it until Knight built it from source, as it
    # builds naabu. re-identify and ghidra, whose makers sign no wheel and no release, are held by supply.ORDERED instead.
    assert supply.NO_IDENTITY_EXEMPT == frozenset({"zap", "scrapling", "garak", "mcp-scan", "pyrit", "invoke-atomic",
                                                   "jwt_tool", "playwright", "smugglex", "proxy", "stealth", "graphql-cop", "sqlmap"})


def test_a_ghidra_trust_row_is_kind_none_with_its_exemption_and_its_three_second_sources():
    # Ghidra's 12.2 release carries one zip and no signature (checked 2026-12-22), so its row is kind none
    # with a 7 day cooldown. Its build takes Gradle's zip too, which Gradle signs; the row, the comment above
    # NO_IDENTITY_EXEMPT and the second source each say the image's build checks that signature.
    [row] = [row for row in supply.trust_rows() if row.tool == "ghidra"]
    assert (row.kind, row.identity, row.key_file, row.file_sha256, row.cooldown_days) == ("none", "", "", "", 7)
    assert "ghidra" not in supply.NO_IDENTITY_EXEMPT and supply.exempt(row) and supply.unfetchable(row) is None
    assert supply.ORDERED["ghidra"] == supply.fingerprint(layout.folder("ghidra", REPO), supply.read_lock("ghidra"))
    assert row.hosts == ("github.com", "services.gradle.org", "repo1.maven.org")
    release, gradle, guava = row.second_source
    # guava is signed and Knight does not check it, so the row says that.
    assert "guava 33.7.2, repo1.maven.org" in guava and "BDB5FA4FE719D787FB3D3197F6D4A1D411E9D1AE (not checked by Knight)" in guava
    assert "release notes of Ghidra 12.2" in release and "github.com/NationalSecurityAgency/ghidra" in release
    assert "the .sha256 file Gradle publishes" in gradle and "https://gradle.org/keys/" in gradle
    assert "EA96F38569C044AAEF7FCF732887F479B0B9771A" in gradle and "not checked" not in gradle
    entry = supply.read_lock("ghidra")
    released = datetime.date.fromisoformat(entry["released"])
    assert released == datetime.date(2026, 10, 22)
    assert released + datetime.timedelta(days=row.cooldown_days) <= datetime.date(2026, 12, 22)
    text = (REPO / "config" / "supply" / "trust.yaml").read_text(encoding="utf-8")
    raw = text[text.index("# Checked 2026-12-22 on the release page"):text.index("  - tool: ghidra")]
    block = " ".join(line.strip().removeprefix("#").strip() for line in raw.splitlines())
    for named in ("one zip and no signature file", "gradle-9.9.4-bin.zip.asc", "the unpack stage checks it with gpgv",
                  "supply.ORDERED holds ghidra by its fingerprint, by the maintainer's order of 2026-12-27", "pins both zips and the signature by SHA-256", "ADD --checksum",
                  "guava 33.7.2 from Maven Central", "beside it that nothing here checks, so its SHA-256 alone holds it",
                  "past its 7 day cooldown on 2026-12-17"):
        assert named in block, named
    lines = (REPO / "src" / "knight" / "supply.py").read_text(encoding="utf-8").splitlines()
    at = [n for n, line in enumerate(lines) if line.startswith("NO_IDENTITY_EXEMPT = ")][0]
    start = at
    while lines[start - 1].startswith("# "):
        start -= 1
    comment = " ".join(line.removeprefix("# ") for line in lines[start:at])
    for named in ("ghidra is held by ORDERED", "one zip and no signature", "OpenPGP signature beside the zip",
                  "the image's build checks it with gpgv",
                  "guava 33.7.2 from Maven Central", "the signature beside it is not checked",
                  "containers/ghidra/tool.lock", "containers/ghidra/Dockerfile", "ghidra leaves that list"):
        assert named in comment, named


def test_reas_trust_row_pins_no_identity_and_says_what_npm_signs_and_what_knight_cannot_read():
    # npm attests REA's release with Sigstore, and Knight has no verifier for that, so the row pins no identity and its comment and the
    # text above NO_IDENTITY_EXEMPT each say so. Ghidra's and Gradle's second sources are ghidra's row's own words.
    rows = {row.tool: row for row in supply.trust_rows()}
    row = rows["rea"]
    assert (row.kind, row.identity, row.key_file, row.file_sha256, row.cooldown_days) == ("npm_lock", "", "", "", 7)
    assert row.hosts == ("registry.npmjs.org", "github.com", "services.gradle.org", "repo1.maven.org")
    record, commit, *others = row.second_source
    assert "npm's own record" in record and "SHA-512" in record
    assert "github.com/morluto/rea" in commit and "b945c9c83362fc49e12082378d09f77b2a386544" in commit
    assert tuple(others) == rows["ghidra"].second_source
    assert "rea" not in supply.NO_IDENTITY_EXEMPT
    entry = supply.read_lock("rea")
    assert (entry["version"], entry["released"]) == ("7.2.0", "2026-12-17")
    text = (REPO / "config" / "supply" / "trust.yaml").read_text(encoding="utf-8")
    raw = text[text.index("# Checked 2026-12-27: npm attests"):text.index("  - tool: rea\n")]
    block = " ".join(line.strip().removeprefix("#").strip() for line in raw.splitlines())
    lines = (REPO / "src" / "knight" / "supply.py").read_text(encoding="utf-8").splitlines()
    start = at = next(n for n, line in enumerate(lines) if line.startswith("NO_IDENTITY_EXEMPT = "))
    while lines[start - 1].startswith("# "):
        start -= 1
    comment = " ".join(line.removeprefix("# ") for line in lines[start:at])
    for where in (block, comment):
        for named in ("Sigstore", "no verifier", "containers/rea/package-lock.json", "containers/rea/tool.lock", "was not checked"):
            assert named in where, named


def test_a_smugglex_trust_row_is_kind_none_with_its_ruled_exemption_and_cooldown():
    # smugglex installs by its pinned SHA-256 alone. Its row is kind none with a 7 day cooldown, as for an
    # upstream that signs nothing, its second source is the .sha256 file the release publishes beside each tarball, the
    # row's comment says the exemption is ruled, and the comment above NO_IDENTITY_EXEMPT says why, with its date.
    [row] = [row for row in supply.trust_rows() if row.tool == "smugglex"]
    assert (row.kind, row.identity, row.key_file, row.file_sha256, row.cooldown_days) == ("none", "", "", "", 7)
    assert row.hosts == ("github.com",)
    assert row.second_source == ("the .sha256 file the release publishes beside each tarball, github.com/hahwul/smugglex",)
    # The release was published at least the cooldown before it was pinned, on the day it was exempted.
    entry = supply.read_lock("smugglex")
    released = datetime.date.fromisoformat(entry["released"])
    assert released == datetime.date(2026, 9, 23)
    assert released + datetime.timedelta(days=row.cooldown_days) <= datetime.date(2026, 12, 7)
    text = (REPO / "config" / "supply" / "trust.yaml").read_text(encoding="utf-8")
    raw = text[text.index("# Checked 2026-12-07: smugglex"):text.index("  - tool: smugglex")]
    block = " ".join(line.strip().removeprefix("#").strip() for line in raw.splitlines())
    for named in ("smugglex publishes no signature Knight can check", "a .sha256 file beside each Linux tarball",
                  "pins both Linux tarballs by SHA-256", "ADD --checksum", "more than 7 days before it was pinned",
                  "a decision of 2026-12-07", "supply.NO_IDENTITY_EXEMPT"):
        assert named in block, named
    assert "refuses to fetch it" not in block and "until a decision exempts it" not in block
    lines = (REPO / "src" / "knight" / "supply.py").read_text(encoding="utf-8").splitlines()
    at = [n for n, line in enumerate(lines) if line.startswith("NO_IDENTITY_EXEMPT = ")][0]
    start = at
    while lines[start - 1].startswith("# "):
        start -= 1
    comment = " ".join(line.removeprefix("# ") for line in lines[start:at])
    for named in ("smugglex joined on 2026-12-07", "in a form Knight checks", "publishes no signature", ".sha256",
                  "prebuilt binary", "SHA-256 alone"):
        assert named in comment, named


def test_a_cache_scanner_trust_row_is_gosumdb_as_naabus_and_off_the_exempt_list():
    # The Web Cache Vulnerability Scanner is built from source at the commit tagged
    # 2.0.0, as naabu is built, so its row has naabu's kind, identity and hosts, the Go checksum database's, with a 7 day
    # cooldown. It left the exempt list it joined, and both the row's comment and the comment above
    # NO_IDENTITY_EXEMPT say so, with the date it joined.
    tool = "web-cache-vulnerability-scanner"
    rows = {row.tool: row for row in supply.trust_rows()}
    row, naabu = rows[tool], rows["naabu"]
    assert (row.kind, row.identity, row.hosts) == ("gosumdb", naabu.identity, naabu.hosts)
    assert (row.key_file, row.file_sha256, row.second_source, row.cooldown_days) == ("", "", (), 7)
    assert tool not in supply.NO_IDENTITY_EXEMPT
    # The commit was published at least the cooldown before it was pinned.
    entry = supply.read_lock("wcvs")
    released = datetime.date.fromisoformat(entry["released"])
    assert released == datetime.date(2025, 8, 24)
    assert released + datetime.timedelta(days=row.cooldown_days) <= datetime.date(2026, 12, 13)
    text = (REPO / "config" / "supply" / "trust.yaml").read_text(encoding="utf-8")
    raw = text[text.index("# The Web Cache Vulnerability Scanner publishes no signature"):text.index(f"  - tool: {tool}")]
    block = " ".join(line.strip().removeprefix("#").strip() for line in raw.splitlines())
    for named in ("from 2026-12-10 it installed its prebuilt binary", "on the exempt list", "builds it from source at the commit tagged 2.0.0", "as naabu is built",
                  "checks every module against go.sum", "pinned for a later release", "more than 7 days before it was pinned"):
        assert named in block, named
    lines = (REPO / "src" / "knight" / "supply.py").read_text(encoding="utf-8").splitlines()
    at = [n for n, line in enumerate(lines) if line.startswith("NO_IDENTITY_EXEMPT = ")][0]
    start = at
    while lines[start - 1].startswith("# "):
        start -= 1
    comment = " ".join(line.removeprefix("# ") for line in lines[start:at])
    for named in ("The Web Cache Vulnerability Scanner was on this set from 2026-12-10", "it is held by go.sum, not by name",
                  "built it from source", "gosumdb"):
        assert named in comment, named


def test_an_invoke_atomic_trust_row_is_kind_none_with_its_dated_comment_and_exemption():
    # The row names the date and what was checked at each of the four
    # upstreams, which pins have a second place to compare a hash and which has none, and the comment above
    # NO_IDENTITY_EXEMPT says the same with the control and when invoke-atomic leaves the set.
    [row] = [row for row in supply.trust_rows() if row.tool == "invoke-atomic"]
    assert (row.kind, row.identity, row.key_file, row.file_sha256, row.cooldown_days) == ("none", "", "", "", 7)
    text = (REPO / "config" / "supply" / "trust.yaml").read_text(encoding="utf-8")
    raw = text[text.index("# Checked 2026-12-05: no upstream of invoke-atomic"):text.index("  - tool: invoke-atomic")]
    block = " ".join(line.strip().removeprefix("#").strip() for line in raw.splitlines())
    for named in ("hashes.sha256 and no .asc or .sig", "only the PowerShell Gallery's SHA-512 package hash",
                  "no releases and is pinned by commit", "The Atomic Red Team test file has none beyond its commit",
                  "Every pin was published at least 7 days before it was taken"):
        assert named in block, named
    lines = (REPO / "src" / "knight" / "supply.py").read_text(encoding="utf-8").splitlines()
    at = [n for n, line in enumerate(lines) if line.startswith("NO_IDENTITY_EXEMPT = ")][0]
    start = at
    while lines[start - 1].startswith("# "):
        start -= 1
    comment = " ".join(line.removeprefix("# ") for line in lines[start:at])
    for named in ("invoke-atomic joined on 2026-12-05", "hashes.sha256", "PowerShell Gallery's package hash",
                  "pinned by commit", "pins every artifact by SHA-256", "nothing at run time",
                  "invoke-atomic leaves this set in the commit", "Microsoft's signed apt repository"):
        assert named in comment, named


def test_the_trust_table_has_no_opa_row(table):
    assert "opa" not in {row.tool for row in supply.trust_rows()}
    assert "opa" not in {row.tool for row in supply.trust_rows(table.root)}
    table.add({**UNSIGNED_ROW, "tool": "opa"})
    assert table.problems() == ["opa: OPA is Knight's judge, pinned by hash in src/knight/opa.py and the anchor's "
                                "[toolchain]; it moves only with a Knight release and has no trust row"]


def test_the_judge_has_no_row_under_another_spelling(table):
    table.add({**UNSIGNED_ROW, "tool": "OPA"})
    assert table.problems() == ["OPA: OPA is Knight's judge, pinned by hash in src/knight/opa.py and the anchor's "
                                "[toolchain]; it moves only with a Knight release and has no trust row"]


@pytest.mark.parametrize("tool", ["zap", "scrapling", "playwright"])
def test_a_row_whose_upstream_does_not_sign_needs_a_second_source(table, tool):
    table.edit(tool, second_source=[])
    kind = {"zap": "registry_digest", "scrapling": "pypi_hash", "playwright": "pypi_hash"}[tool]
    assert table.problems() == [f"{tool}: kind {kind} has no signature Knight checks, so second_source must name at "
                                "least one second source"]


def test_a_row_whose_upstream_signs_needs_no_second_source(table):
    table.edit("nmap", second_source=[])
    assert table.problems() == []


def test_a_second_source_is_a_list_of_names(table):
    table.edit("zap", second_source=["docker.io/zaproxy/zap-stable", ""])
    assert table.problems() == ["zap: second_source must be a list of non-empty strings"]


def test_an_openpgp_row_needs_a_40_hex_fingerprint_and_a_key_file_that_matches_its_pin(table):
    [nmap] = [row for row in supply.trust_rows(table.root) if row.tool == "nmap"]
    key = (table.folder / "keys" / "nmap.asc").read_bytes()
    assert nmap.identity == NMAP_FINGERPRINT
    assert nmap.key_file == "keys/nmap.asc"
    assert nmap.file_sha256 == hashlib.sha256(key).hexdigest()
    assert nmap.key == key
    assert key.startswith(b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n")

    for wrong in (NMAP_FINGERPRINT[:-1], NMAP_FINGERPRINT.lower(), "6B9355D0", NMAP_FINGERPRINT[:20] + " " + NMAP_FINGERPRINT[20:]):
        table.edit("nmap", identity=wrong)
        assert table.problems() == ["nmap: kind openpgp needs identity to be the key's fingerprint, 40 upper-case "
                                    "hexadecimal digits"]
    table.edit("nmap", identity=NMAP_FINGERPRINT)

    table.edit("nmap", key_file="")
    assert table.problems() == ["nmap: kind openpgp needs key_file, a file under config/supply/keys/"]
    for outside in ("trust.yaml", "keys/../trust.yaml", "/etc/passwd", "keys/missing.asc"):
        table.edit("nmap", key_file=outside)
        assert table.problems() == [f"nmap: key_file {outside} is not a file under config/supply/keys/"]
    table.edit("nmap", key_file="keys/nmap.asc")

    table.edit("nmap", file_sha256="")
    assert table.problems() == ["nmap: kind openpgp needs file_sha256, the 64 hexadecimal digit SHA-256 of its key file"]
    table.edit("nmap", file_sha256=nmap.file_sha256)

    (table.folder / "keys" / "nmap.asc").write_bytes(key + b"\n")
    got = hashlib.sha256(key + b"\n").hexdigest()
    assert table.problems() == [f"nmap: keys/nmap.asc has SHA-256 {got}, pinned {nmap.file_sha256}; a key changes "
                                "only with a Knight release that moves its pin"]


def test_a_row_that_pins_no_key_names_no_key_file(table):
    table.edit("zap", key_file="keys/nmap.asc", file_sha256="0" * 64)
    assert table.problems() == ["zap: kind registry_digest pins no key, so key_file and file_sha256 must be empty"]


def test_a_gosumdb_row_names_the_checksum_database_verifier_key(table):
    [naabu] = [row for row in supply.trust_rows(table.root) if row.tool == "naabu"]
    assert naabu.identity.startswith("sum.golang.org+")
    # A changed key, or a key hash that does not match the key, is refused.
    name, key_hash, key = naabu.identity.split("+", 2)
    for wrong in (f"{name}+{key_hash}+{key[:-2]}A=", f"{name}+00000000+{key}", "sum.golang.org", ""):
        table.edit("naabu", identity=wrong)
        assert table.problems() == ["naabu: kind gosumdb needs identity to be the checksum database's verifier key "
                                    "line, <name>+<key hash>+<Ed25519 key>"]


def test_a_sigstore_row_names_the_certificate_identity_and_issuer(table):
    row = {**UNSIGNED_ROW, "tool": "sigstored", "kind": "sigstore",
           "identity": "https://github.com/example/tool/.github/workflows/release.yml@refs/tags/v1 "
                       "https://token.actions.githubusercontent.com"}
    table.add(row)
    assert table.problems() == []
    # Knight has no Sigstore verifier yet, so a Sigstore row needs a second source too (plan, Stop and ask 5).
    table.edit("sigstored", second_source=[])
    assert table.problems() == ["sigstored: kind sigstore has no signature Knight checks, so second_source must name "
                                "at least one second source"]
    table.edit("sigstored", second_source=["a second source"], identity="https://github.com/example/tool/.github/workflows/release.yml@refs/tags/v1")
    assert table.problems() == ["sigstored: kind sigstore needs identity to be the certificate identity, a space, "
                                "and the issuer's https:// address"]


@pytest.mark.parametrize("kind", ["md5", "gpg", "", "OpenPGP"])
def test_a_trust_row_naming_an_unknown_kind_is_refused(table, kind):
    table.edit("zap", kind=kind)
    assert table.problems() == [f"zap: kind {kind!r} is not one of openpgp, openpgp_list, gosumdb, registry_digest, pypi_hash, "
                                "npm_lock, sigstore, none"]


def test_a_trust_row_naming_a_plain_http_host_is_refused(table):
    table.edit("nmap", hosts=["http://nmap.org"])
    assert table.problems() == ["nmap: host http://nmap.org is plain HTTP; a fetch reaches HTTPS hosts only"]
    for wrong in ("nmap.org", "https://nmap.org/dist", "https://nmap.org:8443", "https://user@example.com",
                  "https://NMAP.org", "https://nmap.org/", "https://192.0.2.1", ""):
        table.edit("nmap", hosts=[wrong])
        assert table.problems() == [f"nmap: host {wrong!r} must be https:// and a lower-case host name, with no "
                                    "port, path or user"]
    table.edit("nmap", hosts=["https://nmap.org", "https://nmap.org"])
    assert table.problems() == ["nmap: host https://nmap.org is listed twice"]


def test_a_table_with_a_missing_or_unknown_field_is_refused(table):
    doc = yaml.safe_load((table.folder / "trust.yaml").read_text(encoding="utf-8"))
    del doc["rows"][0]["cooldown_days"]
    doc["rows"][1]["mirror"] = "https://example.com"
    table.write(doc)
    assert table.problems() == ["nmap: missing cooldown_days", "naabu: unknown key mirror"]


def test_a_row_listed_twice_or_a_key_written_twice_is_refused(table):
    doc = yaml.safe_load((table.folder / "trust.yaml").read_text(encoding="utf-8"))
    doc["rows"].append(dict(doc["rows"][0]))
    table.write(doc)
    assert table.problems() == ["nmap: listed twice"]
    text = (REPO / "config" / "supply" / "trust.yaml").read_text(encoding="utf-8")
    (table.folder / "trust.yaml").write_text(text.replace("    kind: openpgp\n", "    kind: openpgp\n    kind: none\n", 1),
                                             encoding="utf-8")
    [problem] = table.problems()
    assert problem.startswith("cannot read config/supply/trust.yaml: duplicate key 'kind'")


def test_the_table_loader_is_the_safe_loader_and_refuses_a_python_tag(table):
    assert issubclass(supply._Loader, yaml.SafeLoader)
    (table.folder / "trust.yaml").write_text('format: !!python/object/apply:os.system ["true"]\nrows: []\n',
                                             encoding="utf-8")
    [problem] = table.problems()
    assert problem.startswith("cannot read config/supply/trust.yaml: ")


def test_a_table_of_another_format_is_refused(table):
    doc = yaml.safe_load((table.folder / "trust.yaml").read_text(encoding="utf-8"))
    doc["format"] = "knight-trust/0"
    table.write(doc)
    assert table.problems() == ["format must be knight-trust/1, the one this Knight reads"]


@pytest.mark.parametrize("days", [-1, 366, "7", True, 1.5])
def test_a_cooldown_is_a_whole_number_of_days(table, days):
    table.edit("nmap", cooldown_days=days)
    assert table.problems() == ["nmap: cooldown_days must be a whole number of days from 0 to 365"]


def test_trust_rows_are_read_only_from_the_checkout(monkeypatch):
    def offline(*args, **kwargs):
        raise AssertionError("the trust table reached for the network")

    monkeypatch.setattr(urllib.request, "urlopen", offline)
    monkeypatch.setattr(socket, "create_connection", offline)
    monkeypatch.setattr(socket, "getaddrinfo", offline)
    # A table and a key planted in the Knight home, where an install writes, change nothing.
    home = Path(os.environ["KNIGHT_HOME"])
    planted = yaml.safe_dump({"format": "knight-trust/1", "rows": [{**UNSIGNED_ROW, "tool": "nmap"}]})
    for where in (home / "config" / "supply", home / "supply", home / "tools", home):
        where.mkdir(parents=True, exist_ok=True)
        (where / "trust.yaml").write_text(planted, encoding="utf-8")
        (where / "keys").mkdir(exist_ok=True)
        (where / "keys" / "nmap.asc").write_text("planted", encoding="utf-8")

    rows = supply.trust_rows()
    assert supply.folder() == REPO / "config" / "supply"
    assert rows == supply.trust_rows(REPO)
    [nmap] = [row for row in rows if row.tool == "nmap"]
    assert (nmap.kind, nmap.identity) == ("openpgp", NMAP_FINGERPRINT)
    assert nmap.key == (REPO / "config" / "supply" / "keys" / "nmap.asc").read_bytes()


def test_playwright_is_hash_only_and_exempt_by_name_with_its_pins_in_place():
    # Playwright's row is pypi_hash and the tool joins NO_IDENTITY_EXEMPT, on three
    # conditions: every wheel pinned by hash, the base image pinned by digest, and a dated line in the trust file
    # saying no publisher identity is checked and why.
    row = {r.tool: r for r in supply.trust_rows()}["playwright"]
    assert (row.kind, row.identity, row.key_file, row.cooldown_days) == ("pypi_hash", "", "", 7)
    assert "playwright" in supply.NO_IDENTITY_EXEMPT and supply.exempt(row)
    browser = REPO / "containers/browser"
    assert supply._hashed_tree(browser) == []
    assert supply._digest_bases(browser) == []
    assert supply._fetches(browser) == []
    pinned = {line.split(" ")[0] for line in supply._logical_lines((browser / "requirements.txt").read_text(encoding="utf-8"))
              if line and not line.startswith("#")}
    # Playwright 1.66.1 asks for greenlet alone (its PyPI requires_dist), so pyee and typing-extensions
    # fall away.
    assert pinned == {"greenlet==3.5.6", "playwright==1.66.1"}
    text = (REPO / "config" / "supply" / "trust.yaml").read_text(encoding="utf-8")
    comment = text.split("  - tool: playwright", 1)[0].rsplit("cooldown_days", 1)[1]
    assert "2026-11-13: no publisher identity is checked for Playwright" in " ".join(comment.replace("#", " ").split())
    # The catalog names containers/browser/ as Playwright's wrapper, so the folder takes a lock,
    # and the lock passes the pin check of its hash-only row.
    assert supply.locked_folders()["browser"] == "playwright"
    assert supply.lock_problems() == []
    assert supply.read_lock("browser")["signer"] == {"kind": "pypi_hash", "identity": ""}
