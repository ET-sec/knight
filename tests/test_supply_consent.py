"""Consent to install the third-party tools: the screen, the answer and the tools chain.

`knight tools install` shows a screen with one block per tool Knight builds from a folder with a tool lock, in
catalog order: the version and tier, the official source, the license, what the upstream signs and the identity Knight
pins for it, the build folder and each artifact, then the lock hash (the SHA-256 of the canonical map of every lock
entry shown) and the screen's own SHA-256. The answer goes into the tools chain, `<Knight home>/tools/chain.jsonl`,
written with the audit chain's own entry format and hash rules under one reserved id no engagement can take. A
consent covers the lock hash it names and nothing else.

No test here reaches the network: every fetch and build function fails the test if it is called.

`--accept-lock` consents only in CI mode, as knight ci detects its job (ci.mode_refusal), only with the current lock
hash exactly, and only from a process that holds no run credential (the operator's command, never the run loop)
(owner answers of 2026-11-03, third set). (S1, 2e's D-B), CI mode also takes the root-owned CI
runner marker, which holds the one lock hash it accepts, and a consent by the flag is recorded as "how": "ci_marker"
with the marker's path and that hash.
"""

import ast
import hashlib
import json
import os
import re
from pathlib import Path

import pytest

import anchorfix
from knight import anchor, audit, ci, credential, daemons, decision, images, paths, supply
from test_supply_lock import calls_proposed, copy_repo

# The tools the screen lists, in catalog order, with each one's build folder, license and official source.
SHOWN = (("nmap", "nmap", "Nmap Public Source License", "https://nmap.org"),
         ("naabu", "naabu", "MIT", "https://github.com/projectdiscovery/naabu"),
         ("zap", "zap", "Apache-2.0", "https://github.com/zaproxy/zaproxy"),
         ("playwright", "browser", "Apache-2.0", "https://playwright.dev"),
         ("stealth", "stealth", "Apache-2.0", "https://github.com/Kaliiiiiiiiii-Vinyzu/patchright-python"),
         ("scrapling", "crawler", "BSD-3-Clause", "https://github.com/D4Vinci/Scrapling"),
         ("jwt_tool", "jwt_tool", "GPL-3.0", "https://github.com/ticarpi/jwt_tool"),
         ("garak", "garak", "Apache-2.0", "https://github.com/NVIDIA/garak"),
         ("pyrit", "pyrit", "MIT", "https://github.com/microsoft/PyRIT"),
         ("mcp-scan", "agent-scan", "Apache-2.0", "https://github.com/snyk/agent-scan"),
         ("nuclei", "nuclei", "MIT", "https://github.com/projectdiscovery/nuclei"),
         ("rea", "rea", "MIT", "https://github.com/morluto/rea"),
         ("ghidra", "ghidra", "Apache-2.0", "https://github.com/NationalSecurityAgency/ghidra"),
         ("re-identify", "re-identify", "Apache-2.0", "https://github.com/lief-project/LIEF"),
         ("tshark", "tshark", "GPL-2.0-or-later", "https://www.wireshark.org"),
         ("zeek", "zeek", "BSD-3-Clause", "https://zeek.org"),
         ("subfinder", "subfinder", "MIT", "https://github.com/projectdiscovery/subfinder"),
         ("s3scanner", "s3scanner", "MIT", "https://github.com/sa7mon/S3Scanner"),
         ("dnsx", "dnsx", "MIT", "https://github.com/projectdiscovery/dnsx"),
         ("graphql-cop", "graphql-cop", "MIT", "https://github.com/dolevf/graphql-cop"),
         ("grpcurl", "grpcurl", "MIT", "https://github.com/fullstorydev/grpcurl"),
         ("smugglex", "smugglex", "MIT", "https://github.com/hahwul/smugglex"),
         ("web-cache-vulnerability-scanner", "wcvs", "Apache-2.0", "https://github.com/Hackmanit/Web-Cache-Vulnerability-Scanner"),
         ("sqlmap", "sqlmap", "GPL-2.0-or-later", "https://github.com/sqlmapproject/sqlmap"),
         ("ffuf", "ffuf", "MIT", "https://github.com/ffuf/ffuf"),
         ("invoke-atomic", "invoke-atomic", "MIT", "https://github.com/redcanaryco/invoke-atomicredteam"),
         ("kubescape", "kubescape", "Apache-2.0", "https://github.com/kubescape/kubescape"),
         # Knight's own relay, after the catalog's tools (17B's W1a, D8 A): its source and licence are h11's.
         ("proxy", "proxy", "MIT", "https://github.com/python-hyper/h11"))
ANSWER_KEYS = {"lock_sha256", "screen_sha256", "tools", "how", "pid"}
SCOPE = {"engagement": "lab-001", "halted": False, "window": {"start": "2026-01-01T00:00:00Z", "end": "2099-01-01T00:00:00Z"}}


@pytest.fixture(autouse=True)
def _a_mac(monkeypatch):
    """A Mac, wherever the tests run, so the install takes the re lane's tools with the others. The tests of a machine that is none say so themselves."""
    monkeypatch.setattr(supply, "on_a_mac", lambda: True)


@pytest.fixture(autouse=True)
def _outside_github_actions(monkeypatch):
    # Knight's own CI runs these tests inside a GitHub Actions job, whose event would otherwise reach ci.mode_refusal.
    monkeypatch.delenv("GITHUB_EVENT_NAME", raising=False)
    monkeypatch.delenv("GITHUB_EVENT_PATH", raising=False)


@pytest.fixture(autouse=True)
def _no_run_credential_left_by_another_test(monkeypatch):
    # credential._ISSUED lists the run credentials this process made, and it outlives a test: one made by an earlier
    # test in the same worker would refuse the flag here for a reason the test never set up.
    # A test that makes its own credential still fills the list for its own run.
    monkeypatch.setattr(credential, "_ISSUED", [])


def github_job(monkeypatch, tmp_path, name="push", payload=None):
    """The event a GitHub Actions job names: GITHUB_EVENT_NAME, and the payload file at GITHUB_EVENT_PATH."""
    monkeypatch.setenv("GITHUB_EVENT_NAME", name)
    path = tmp_path / "event.json"
    path.write_text(json.dumps({} if payload is None else payload), encoding="utf-8")
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(path))


def anchor_installed(monkeypatch, tmp_path, *, admin=False):
    """A stand-in for the root-owned anchor that pins this test's home, with admin mode on or off."""
    anchorfix.install(tmp_path, monkeypatch, anchorfix.text(paths.home(), admin="true" if admin else "false"))


def holds_no_run_credential(monkeypatch):
    """This process made no run credential: other tests in the same worker made theirs in their own homes."""
    monkeypatch.setattr(credential, "_ISSUED", [], raising=False)


@pytest.fixture
def ci_mode(monkeypatch, tmp_path):
    """CI mode as knight ci detects its job: a GitHub Actions push event, under an installed anchor with admin mode off
    and the root-owned CI runner marker beside it, holding this checkout's lock hash, in a process that made no run
    credential. Returns a function that writes the marker again for another lock hash."""
    github_job(monkeypatch, tmp_path)
    anchor_installed(monkeypatch, tmp_path)
    anchorfix.ci_runner(tmp_path, supply.screen().lock_sha256)
    holds_no_run_credential(monkeypatch)
    return lambda lock_sha256: anchorfix.ci_runner(tmp_path, lock_sha256)


@pytest.fixture
def no_install(monkeypatch):
    """Every way an install fetches, verifies, builds or writes the machine lock fails the test."""

    def refuse(name):
        def called(*args, **kwargs):
            pytest.fail(f"{name} ran, and nothing may fetch, build or write the machine lock here")
        return called

    for name in ("fetch", "stage", "write_machine_lock", "verify_openpgp", "verify_openpgp_list", "_download_file", "_download_bytes"):
        monkeypatch.setattr(supply, name, refuse(f"supply.{name}"))
    for name in ("ready", "_build"):
        monkeypatch.setattr(images, name, refuse(f"images.{name}"))


@pytest.fixture
def repo(tmp_path):
    return copy_repo(tmp_path / "repo")


def block(text: str, tool: str) -> str:
    """The screen's block for `tool`: the paragraph whose first line starts with the tool's name and a space, or for
    one of Knight's own builds (supply.IN_HOUSE) its name and a comma."""
    (found,) = [b for b in text.split("\n\n") if b.startswith((f"{tool} ", f"{tool},"))]
    return found


def never(question: str) -> bool:
    pytest.fail("a person was asked, and nobody may be asked here")


def quiet(text: str) -> None:
    return None


def test_the_screen_lists_source_license_signer_and_folder_for_every_tool(no_install):
    shown = supply.screen()
    text = shown.text
    # One block per tool, in catalog order, Playwright's from containers/browser/ among them, and none for OPA, the gate's judge.
    starts = [text.index(f"\n{tool} " if tool not in supply.IN_HOUSE else f"\n{tool},") for tool, *_ in SHOWN]
    assert starts == sorted(starts)
    assert not [b for b in text.split("\n\n") if b.split(" ", 1)[0].lower() == "opa"]
    for tool, folder, license, source in SHOWN:
        entry = supply.read_lock(folder)
        found = block(text, tool)
        if tool in shown.refused:
            continue
        own = supply.IN_HOUSE.get(tool)
        assert found.startswith(f"{tool}, {own['what']}, with its one package, {own['package']} {entry['version']}; "
                                "repository tier" if own else f"{tool} {entry['version']}, repository tier")
        assert f"Official source: {source}" in found
        assert f"License: {license}" in found
        # The path from the repository's root, so a reader who looks before saying yes finds the folder there.
        stands = re.search(r"^  Build folder: (\S+)/ \(", found, re.M)
        assert stands and stands[1] in (f"containers/{folder}", f"sandbox/{folder}"), found
        assert (Path(__file__).resolve().parents[1] / stands[1] / "tool.lock").is_file(), stands[1]
        assert "Knight builds the image on this machine and never ships the tool" in found
        assert f"Lock entry SHA-256: {supply.lock_sha256(entry)}" in found
    nmap = block(text, "nmap")
    assert "Upstream signs: each release with OpenPGP; Knight checks the signature with gpgv against the key it pins, " \
           "fingerprint 436D66AB9A798425FDA0E3F801AF9F036B9355D0" in nmap
    # The owner's approved wording (2026-11-04): exactly these two license lines, and the counsel note never on screen.
    assert [line for line in nmap.split("\n") if line.startswith("  License")] == [
        "  License: Nmap Public Source License. You install nmap from nmap.org yourself: Knight fetches it from there on "
        "your yes and does not redistribute it",
        "  License terms: https://nmap.org/npsl/",
    ]
    assert "counsel" not in text.lower() and "License note" not in text
    assert "Artifact nmap-7.993.tar.bz2: https://nmap.org/dist/nmap-7.993.tar.bz2, SHA-256 " \
           "270e55f04915bfcecb5db8feb959d4c5ba86a48c094520a4f1c07571e1c79c59, size not recorded in the lock" in nmap
    naabu = block(text, "naabu")
    assert "sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8" in naabu
    # The screen says what checks naabu's module in this release, go.sum, and that the pinned
    # database key waits for a later one, so nobody reads it as used.
    assert "Upstream signs: nothing on the release itself; the pinned Go builder checks the module against go.sum, " \
           "which the lock's module line matches" in naabu
    assert "Knight pins the Go checksum database's key sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+" \
           "s3Ux18htTTAD8OuAn8 for a later release and does not use it yet" in naabu
    assert "vouches" not in naabu
    assert "Artifact module: github.com/projectdiscovery/naabu/v2 v2.8.0, h1:" in naabu
    # The rows that pin no identity say so plainly, and install as the tools exempt by name (D-A, with
    # 2e's limit c: the screen says "no signer identity, pinned hash only"). Why, for each, is the test below's.
    # smugglex joined them, so no block on the screen says the install refuses its tool. The Web Cache Vulnerability
    # Scanner is none of them; its block is naabu's kind, below.
    for tool in ("zap", "scrapling", "garak", "mcp-scan", "pyrit", "smugglex", "invoke-atomic", "playwright", "proxy", "jwt_tool"):
        found = block(text, tool)
        named = f"{tool}, {supply.IN_HOUSE[tool]['what']}," if tool in supply.IN_HOUSE else tool
        assert "Upstream signs: nothing Knight checks; Knight checks the hash in the lock" in found
        assert f"Exempt by name: no signer identity, pinned hash only. {named} {supply.EXEMPT_WORDS[tool]}; the install " \
               "checks this lock against the pins its build folder builds from" in found
        assert "Not installed yet" not in found and "License note" not in found
    # Every tool of the screen is current, so no block says the install leaves its tool out.
    assert sorted(b.split(" ", 1)[0] for b in text.split("\n\n") if "Not installed yet" in b) == []
    for tool in ("ghidra", "re-identify", "rea"):
        assert "Not installed yet" not in block(text, tool) and "Exempt by name" in block(text, tool)
    assert "Artifact image: ghcr.io/zaproxy/zaproxy:2.17.1@sha256:" in block(text, "zap")
    assert "167876 bytes" in block(text, "scrapling")
    # Playwright's lock names both Linux wheels.
    playwright = block(text, "playwright")
    for arch in ("manylinux1_x86_64", "manylinux_2_17_aarch64.manylinux2014_aarch64"):
        assert f"Artifact playwright-1.66.1-py3-none-{arch}.whl: https://files.pythonhosted.org/packages/" in playwright
    assert "Upstream signs: nothing Knight checks; Knight checks the hash in the lock (each wheel's SHA-256)" in playwright
    # metasploit has a trust row and a folder, but its catalog row names no build folder (wrapper) until the
    # catalog half, so the screen lists it alone among the tools this command does not install.
    assert "Also not installed by this command: metasploit, which the catalog names no build folder for yet" in text
    # A yes to Playwright lets its second image build too, so the screen names that image, and no other tool's.
    assert ("\n  Second image: containers/browser-signin/, built by knight tools build and knight net images export from the same base and "
            "the same pinned packages, only while a yes to playwright is the newest answer here\n") in playwright
    assert text.count("Second image: ") == 1
    # The lock hash is the SHA-256 of the canonical map of every lock entry shown, and the screen hash covers every
    # line above its own.
    entries = {tool: supply.read_lock(folder) for tool, folder, *_ in SHOWN}
    assert shown.lock_sha256 == hashlib.sha256(supply.canonical_lock_bytes(entries)).hexdigest()
    assert f"\nLock hash: {shown.lock_sha256}\n" in text
    body, last = text.rstrip("\n").rsplit("\n", 1)
    assert last == f"Screen SHA-256: {shown.screen_sha256}"
    assert shown.screen_sha256 == hashlib.sha256((body + "\n").encode("utf-8")).hexdigest()
    assert list(shown.tools) == [{"tool": tool, "version": entries[tool]["version"],
                                  "lock_entry_sha256": supply.lock_sha256(entries[tool])} for tool, *_ in SHOWN]


# The screen says why each tool exempt by name has no signer identity, in words its trust
# row gives. garak, mcp-scan and pyrit have none to check, as PyPI publishes no attestation for their releases; ZAP and
# Scrapling keep the spike P3 words. The test below failed before its fix: one sentence named spike P3 for all four.
def test_each_tool_exempt_by_name_says_why_in_the_words_its_trust_row_gives(no_install):
    text = supply.screen().text
    rows = {row.tool: row for row in supply.trust_rows()}
    lines = (supply.folder() / "trust.yaml").read_text(encoding="utf-8").splitlines()
    pypi = "installs by pinned hash only: PyPI publishes no attestation for its release, so there is no signer to check"
    p3 = "installs without one, since nobody has yet confirmed what its upstream signs"
    # invoke-atomic's upstreams are not on PyPI, so it has words of its own, and
    # smugglex, whose one upstream signs no release either, takes the same words, and jwt_tool, whose
    # source is a commit's archive and whose PyPI files Knight checks by hash alone, takes them too.
    unsigned = "installs by pinned hash only: its upstreams publish no signature Knight can check"
    unverified = ("installs by pinned hash only: PyPI attests its wheels, but Knight has no Sigstore verifier to check "
                  "that attestation")
    # The relay's sentence names its one package, since the relay is not the package (17B's W1a).
    relay = ("installs h11 0.16.0 by pinned hash only: PyPI publishes no attestation for that release, so there is no "
             "signer to check")
    # What stands on the block of a tool supply.ORDERED holds, and on no other.
    ordered = f"installs by its fingerprint alone, {supply.ORDER}"
    assert set(supply.EXEMPT_WORDS) == supply.NO_IDENTITY_EXEMPT == {"zap", "scrapling", "garak", "mcp-scan", "pyrit",
                                                                       "invoke-atomic", "playwright", "smugglex", "proxy", "jwt_tool",
                                                                       "stealth", "graphql-cop", "sqlmap"}
    assert supply.EXEMPT_WORDS["smugglex"] == supply._NO_SIGNATURE == unsigned
    assert supply.EXEMPT_WORDS["jwt_tool"] == supply._NO_SIGNATURE == unsigned
    for tool in sorted(supply.NO_IDENTITY_EXEMPT):
        # The comment above the tool's row in config/supply/trust.yaml, the table's own account of its row.
        at = lines.index(f"  - tool: {tool}")
        start = at
        while lines[start - 1].startswith("  #"):
            start -= 1
        comment = " ".join(line.removeprefix("  #").strip() for line in lines[start:at])
        unattested = "PyPI publishes no attestation for" in comment
        no_verifier = "no publisher identity is checked for" in comment and "Knight has no Sigstore verifier" in comment
        assert unattested == (tool in ("garak", "mcp-scan", "pyrit", "proxy")), tool
        # The stealth image's patchright wheels are attested as Playwright's are.
        assert no_verifier == (tool in ("playwright", "stealth")), tool
        assert not rows[tool].identity and (rows[tool].kind == "pypi_hash" or not (unattested or no_verifier))
        no_signature = (f"no upstream of {tool} publishes a signature Knight can check" in comment
                        or f"{tool} publishes no signature Knight can check" in comment)
        assert no_signature == (tool in ("invoke-atomic", "smugglex", "jwt_tool", "graphql-cop", "sqlmap")), tool
        own = {"proxy": relay}
        words = own[tool] if tool in own else pypi if unattested else unverified if no_verifier else unsigned \
            if no_signature else p3
        assert supply.EXEMPT_WORDS[tool] == words
        found = block(text, tool)
        named = f"{tool}, {supply.IN_HOUSE[tool]['what']}," if tool in supply.IN_HOUSE else tool
        assert f"Exempt by name: no signer identity, pinned hash only. {named} {words}; the install checks this lock " \
               "against the pins its build folder builds from" in found
        for other in {pypi, p3, unsigned, unverified, relay, ordered} - {words}:
            assert other not in found


# re-identify and ghidra install by the maintainer's order, each by its fingerprint: the screen says so, and that Knight checks
# no signature. The lock and requirements.txt hold re-identify to its two files and that one package.
def test_re_identify_says_it_is_held_by_its_fingerprint_and_names_its_two_files(no_install):
    entry = supply.read_lock("re-identify")
    words = f"installs by its fingerprint alone, {supply.ORDER}: Knight checks no signature on it"
    assert sorted(a["name"] for a in entry["artifacts"]) == [
        f"lief-{entry['version']}-cp312-abi3-manylinux_2_28_{machine}.whl" for machine in ("aarch64", "x86_64")]
    pinned = (Path(__file__).resolve().parents[1] / "containers/re-identify" / "requirements.txt").read_text(encoding="utf-8").splitlines()
    assert [line for line in pinned if line and not line.startswith((" ", "#"))] == [f"lief=={entry['version']} \\"]
    found = block(supply.screen().text, "re-identify")
    assert words in found and "Exempt by name" in found and "Not installed yet: " not in found
    assert supply.EXEMPT_WORDS["garak"] not in found and supply.EXEMPT_WORDS["zap"] not in found


# Ghidra signs no release and Gradle, which its image is built with, signs its zip: the screen gives the order and the
# fingerprint, and the trust row's second source says that the image's build checks Gradle's signature.
def test_ghidra_says_its_release_is_unsigned_and_that_the_build_checks_gradles_signature(no_install):
    words = f"installs by its fingerprint alone, {supply.ORDER}: Knight checks no signature on it"
    found = block(supply.screen().text, "ghidra")
    assert words in found and "Exempt by name" in found and "Not installed yet: " not in found
    assert supply._NO_SIGNATURE not in found
    for artifact in supply.read_lock("ghidra")["artifacts"]:
        assert f"Artifact {artifact['name']}: {artifact['url']}" in found and artifact["sha256"] in found, artifact["name"]


# A Linux runner fetched 721 MB twice for tools whose calls run on a Mac alone, and one of those fetches failing took every other live test with it.
NOT_HERE = "a call to {0} runs on a Mac alone, in knight-re, and this machine is none, so this install leaves it out and fetches nothing for it; to install it all the " \
           "same, run knight tools install --also {0}"


def test_a_machine_that_is_no_mac_leaves_the_re_lanes_tools_out_by_name_and_no_other(no_install, monkeypatch):
    on_a_mac = supply.screen()
    monkeypatch.setattr(supply, "on_a_mac", lambda: False)
    here = supply.screen()
    assert set(here.refused) - set(on_a_mac.refused) == {"ghidra", "re-identify", "rea"} and here.lock_sha256 == on_a_mac.lock_sha256
    for tool in ("ghidra", "re-identify", "rea"):
        assert here.refused[tool] == NOT_HERE.format(tool) and f"Not installed yet: {NOT_HERE.format(tool)}" in block(here.text, tool)
    # Asked for by name, one is taken, and the two others stay out.
    asked = supply.screen(also=("ghidra",))
    assert "ghidra" not in asked.refused and {"re-identify", "rea"} <= set(asked.refused) and "Not installed yet" not in block(asked.text, "ghidra")


def test_only_a_tool_whose_one_lane_is_re_is_left_out_for_the_machine(monkeypatch):
    monkeypatch.setattr(supply, "on_a_mac", lambda: False)
    row = next(row for row in supply.trust_rows() if row.tool == "ghidra")
    for listed, out in (({"status": "current", "lanes": ["re"]}, True), ({"status": "deprecated", "lanes": ["re"]}, True), ({"status": "current", "lanes": ["re", "web"]}, False),
                        ({"status": "current", "lanes": ["web"]}, False), ({"status": "current"}, False), ({"status": "retired", "lanes": ["re"]}, False), (None, False)):
        assert supply.left_out(row, {"ghidra": listed}) is out, listed
    monkeypatch.setattr(supply, "on_a_mac", lambda: True)
    assert supply.left_out(row, {"ghidra": {"status": "current", "lanes": ["re"]}}) is False


def test_the_daily_scan_builds_the_re_lanes_tools_on_a_machine_that_is_no_mac_too(monkeypatch):
    # The scan runs on Linux alone, so what it leaves out nobody would look at (scripts/tool_freshness.py asks status_refusal).
    monkeypatch.setattr(supply, "on_a_mac", lambda: False)
    rows = {row.tool: row for row in supply.trust_rows()}
    assert [supply.status_refusal(rows[tool]) for tool in ("ghidra", "re-identify", "rea")] == [None, None, None]


# REA's fingerprint was written anew after the order it stands on, so the screen says so, and says it of no other tool.
def test_rea_says_that_its_fingerprint_is_newer_than_the_order_and_that_nobody_looked_at_it(no_install):
    words = (f"installs by its fingerprint alone, {supply.ORDER}; its fingerprint was written anew on 2026-12-31 for a mend, and the maintainer has not "
             "looked at it: Knight checks no signature on it")
    assert words in block(supply.screen().text, "rea") and set(supply.ORDERED_ANEW) == {"rea"} <= set(supply.ORDERED)
    for tool in ("ghidra", "re-identify"):
        assert "written anew" not in block(supply.screen().text, tool)


def test_invoke_atomic_shows_its_own_words_and_never_the_pypi_sentence(no_install, monkeypatch):
    # The garak sentence names PyPI and would be false for invoke-atomic, whose upstreams are
    # a GitHub release, the PowerShell Gallery, a git commit and the Ubuntu archive.
    as_it_stands = block(supply.screen().text, "invoke-atomic")
    calls_proposed(monkeypatch, "invoke-atomic")
    found = block(supply.screen().text, "invoke-atomic")
    # A catalog that calls it proposed, with nobody's yes to its install: its block says that in place of the
    # exempt line, which comes back with the yes.
    assert "  Not installed yet: invoke-atomic is proposed in the catalog and Knight's maintainer has not agreed yet to install it, so this install refuses invoke-atomic and fetches nothing for it" in found
    assert "Exempt by name" not in found
    # That sentence stands alone: the block listed some twenty files of a tool the install takes none of.
    assert found.split("\n") == [f"invoke-atomic {supply.read_lock('invoke-atomic')['version']}", f"  Not installed yet: {supply.screen().refused['invoke-atomic']}"]
    monkeypatch.setattr(supply, "PROPOSED_AGREED", supply.PROPOSED_AGREED | {"invoke-atomic": ("2026-12-22", "a yes in a test", "a test")})
    # A yes alone leaves it out until somebody asks for it by name, since no call can use a proposed tool.
    assert "knight tools install --also invoke-atomic" in block(supply.screen().text, "invoke-atomic")
    found = block(supply.screen(also=("invoke-atomic",)).text, "invoke-atomic")
    assert found == as_it_stands
    assert "Not installed yet" not in found and "Build folder: containers/invoke-atomic/" in found and found.count("  Artifact ") > 10
    assert "invoke-atomic installs by pinned hash only: its upstreams publish no signature Knight can check; the " \
           "install checks this lock against the pins its build folder builds from" in found
    assert "PyPI" not in found and "nobody has yet confirmed" not in found
    assert "Upstream signs: nothing Knight checks; Knight checks the hash in the lock" in found
    assert supply.EXEMPT_WORDS["invoke-atomic"] != supply.EXEMPT_WORDS["garak"]


def test_smugglex_installs_exempt_by_name_on_its_pinned_hashes_alone(no_install):
    # smugglex publishes a .sha256 file beside each release tarball and no signature, so it joins the tools
    # exempt by name with invoke-atomic's words. Its block says so and no longer says the install refuses it.
    assert "smugglex" in supply.NO_IDENTITY_EXEMPT
    assert supply.EXEMPT_WORDS["smugglex"] == supply._NO_SIGNATURE
    [row] = [row for row in supply.trust_rows() if row.tool == "smugglex"]
    assert supply.exempt(row) and supply.unfetchable(row) is None
    found = block(supply.screen().text, "smugglex")
    assert "smugglex installs by pinned hash only: its upstreams publish no signature Knight can check; the install " \
           "checks this lock against the pins its build folder builds from" in found
    assert "Not installed yet" not in found and "PyPI" not in found and "nobody has yet confirmed" not in found


def test_the_cache_scanner_installs_as_naabu_does_its_module_checked_against_go_sum(no_install):
    # The Web Cache Vulnerability Scanner is built from source as naabu is, so it is
    # off the exempt list, and its block says what naabu's says: the pinned Go builder checks its module against go.sum,
    # and the database key waits for a later release. It installs; no block says it is exempt or refused.
    tool = "web-cache-vulnerability-scanner"
    assert tool not in supply.NO_IDENTITY_EXEMPT and tool not in supply.EXEMPT_WORDS
    [row] = [row for row in supply.trust_rows() if row.tool == tool]
    assert not supply.exempt(row) and supply.unfetchable(row) is None
    found = block(supply.screen().text, tool)
    assert "Upstream signs: nothing on the release itself; the pinned Go builder checks the module against go.sum, " \
           "which the lock's module line matches" in found
    assert f"Knight pins the Go checksum database's key {row.identity} for a later release and does not " \
           "use it yet" in found
    assert "Artifact module: github.com/Hackmanit/Web-Cache-Vulnerability-Scanner v0.0.0-20250824140513-dcbff2215b7a, " \
           "h1:" in found
    assert "Exempt by name" not in found and "Not installed yet" not in found


def test_the_screen_refuses_a_lock_that_breaks_its_pins(repo, no_install):
    entry = json.loads((repo / "containers/nmap" / supply.LOCK).read_bytes())
    entry["signer"]["identity"] = "0" * 40
    (repo / "containers/nmap" / supply.LOCK).write_bytes(supply.canonical_lock_bytes(entry))
    with pytest.raises(supply.ConsentError, match="containers/nmap/tool.lock: signer is"):
        supply.screen(repo)


def test_the_tools_chain_verifies_with_audit_rules(ci_mode, no_install):
    shown = supply.screen()
    first = supply.consent(at_terminal=True, confirm=lambda question: False, accept_lock=None, show=quiet)
    second = supply.consent(at_terminal=False, confirm=never, accept_lock=shown.lock_sha256, show=quiet)
    path = supply.tools_chain()
    assert path == paths.home() / "tools" / "chain.jsonl"
    assert path.stat().st_mode & 0o777 == 0o600 and path.parent.stat().st_mode & 0o777 == 0o700
    assert audit.verify(path) == 2
    lines = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    assert lines == [first, second] == supply.tools_entries()
    assert [e["kind"] for e in lines] == ["tool_declined", "tool_consent"]
    assert [e["seq"] for e in lines] == [0, 1] and lines[0]["prev"] == audit.GENESIS
    assert lines[1]["prev"] == lines[0]["hash"]
    for e in lines:
        assert e["engagement"] == supply.TOOLS_CHAIN_ID and e["sync"] == "full" and e["hash"] == audit._digest(e)
    assert set(lines[0]["data"]) == ANSWER_KEYS and set(lines[1]["data"]) == ANSWER_KEYS | {"marker"}
    assert lines[0]["data"]["how"] == "terminal" and lines[1]["data"]["how"] == "ci_marker"
    # No engagement chain was written.
    assert not (paths.home() / "audit").exists()
    # An edited line breaks the chain for audit's verify and for the tools chain's own reader, and takes no entry.
    text = path.read_text(encoding="utf-8")
    path.write_text(text.replace('"how": "terminal"', '"how": "flag"', 1), encoding="utf-8")
    with pytest.raises(audit.AuditError, match="entry 0 was changed"):
        audit.verify(path)
    with pytest.raises(audit.AuditError):
        supply.tools_entries()
    with pytest.raises(audit.AuditError):
        supply.consent(at_terminal=False, confirm=never, accept_lock=shown.lock_sha256, show=quiet)
    assert len(path.read_text(encoding="utf-8").splitlines()) == 2


def test_the_tools_chain_refuses_a_symbolic_link_or_a_shared_folder(tmp_path, no_install):
    path = supply.tools_chain()
    paths.private_dir(path.parent)
    target = tmp_path / "elsewhere.jsonl"
    target.write_text("", encoding="utf-8")
    path.symlink_to(target)
    with pytest.raises(audit.AuditError, match="symbolic link"):
        supply.consent(at_terminal=True, confirm=lambda question: False, accept_lock=None, show=quiet)
    assert target.read_text(encoding="utf-8") == ""
    path.unlink()
    path.parent.chmod(0o770)
    with pytest.raises(audit.AuditError, match="writable by other users"):
        supply.consent(at_terminal=True, confirm=lambda question: False, accept_lock=None, show=quiet)
    assert not path.exists()


def test_the_tools_chain_id_is_refused_as_an_engagement_id():
    reserved = supply.TOOLS_CHAIN_ID
    assert not paths.safe_id(reserved)
    with pytest.raises(audit.AuditError, match="cannot name a file"):
        audit.chain_path(reserved)
    with pytest.raises(audit.AuditError, match="cannot name a file"):
        audit.append(reserved, "call", {})
    # No engagement id names the tools chain's file: every engagement chain sits in the audit folder.
    assert supply.tools_chain().parent != audit.chain_path("lab-001").parent
    assert not (paths.home() / "audit").exists()


def test_a_consent_for_one_lock_does_not_install_another(repo, ci_mode, no_install):
    # Each refusal is asked of supply.install itself, which must raise before anything is fetched or built (no_install).

    def install(given):
        return supply.install(given, repo, docker=daemons.lanes())

    before = supply.screen(repo)
    ci_mode(before.lock_sha256)
    entry = supply.consent(at_terminal=False, confirm=never, accept_lock=before.lock_sha256, show=quiet, root=repo)
    assert entry["kind"] == "tool_consent" and entry["data"]["lock_sha256"] == before.lock_sha256
    assert supply.consented(entry, repo) == entry
    # The nmap lock moves between the screen and the install: the consent covers the old lock hash only.
    lock = json.loads((repo / "containers/nmap" / supply.LOCK).read_bytes())
    lock["artifacts"][0]["size"] = 13_000_000
    (repo / "containers/nmap" / supply.LOCK).write_bytes(supply.canonical_lock_bytes(lock))
    after = supply.screen(repo)
    assert after.lock_sha256 != before.lock_sha256
    with pytest.raises(supply.ConsentError) as refused:
        install(entry)
    assert before.lock_sha256 in str(refused.value) and after.lock_sha256 in str(refused.value)
    with pytest.raises(supply.ConsentError, match="--accept-lock"):
        supply.consent(at_terminal=False, confirm=never, accept_lock=before.lock_sha256, show=quiet, root=repo)
    # A consent that is not the newest answer, or an entry that is not in the tools chain, covers nothing.
    newer = supply.consent(at_terminal=True, confirm=lambda question: False, accept_lock=None, show=quiet, root=repo)
    assert newer["kind"] == "tool_declined"
    with pytest.raises(supply.ConsentError, match="newest answer"):
        install(newer)
    # The stale consent, behind a newer decline, for a lock that has since moved, still installs nothing.
    with pytest.raises(supply.ConsentError):
        install(entry)
    forged = dict(entry, data=dict(entry["data"], lock_sha256=after.lock_sha256))
    with pytest.raises(supply.ConsentError, match="not an entry of the tools chain"):
        install(forged)
    assert not supply.machine_lock_path().exists()


def test_the_answers_change_no_fact_an_engagement_plan_rests_on():
    for kind in ("tool_consent", "tool_declined", "tool_installed", "tool_install_failed"):
        assert kind in decision.NO_FACT


def test_in_use_names_each_engagement_with_open_work_or_a_live_run_credential():
    from datetime import UTC, datetime, timedelta

    daemon = {"name": "lanes", "host": "unix:///tmp/test.sock", "id": "test-daemon"}
    audit.append("eng-open", "call_started", {"run_id": "r1", "daemon": daemon})
    later = (datetime.now(UTC) + timedelta(minutes=10)).isoformat()
    audit.append("eng-cred", "credential_issue", {"run_id": "r2", "token_id": "abcd1234", "replaces": None,
                                                  "expires": later})
    # A credential that expired, one that was revoked, and a call that closed its start leave nothing in use.
    earlier = (datetime.now(UTC) - timedelta(minutes=1)).isoformat()
    audit.append("eng-old", "credential_issue", {"run_id": "r3", "token_id": "efgh5678", "replaces": None,
                                                 "expires": earlier})
    audit.append("eng-revoked", "credential_issue", {"run_id": "r4", "token_id": "ijkl9012", "replaces": None,
                                                     "expires": later})
    audit.append("eng-revoked", "credential_revoke", {"run_id": "r4", "token_id": "ijkl9012", "reason": "done"})
    start = audit.append("eng-done", "call_started", {"run_id": "r5", "daemon": daemon})
    audit.append("eng-done", "call", {"run_id": "r5", "start_entry": start["seq"]})
    found = supply.in_use()
    assert len(found) == 2
    assert found[0].startswith("engagement eng-cred has a run credential for run r2 that expires at ")
    assert found[1].startswith("engagement eng-open has open work: entry 0")
    # A chain Knight cannot verify cannot say it is idle, so it counts as in use.
    chain = audit.chain_path("eng-old")
    chain.write_text(chain.read_text(encoding="utf-8").replace("efgh5678", "zzzz5678"), encoding="utf-8")
    assert any(line.startswith("engagement eng-old: its audit chain does not verify") for line in supply.in_use())


def test_work_from_before_a_close_leaves_nothing_in_use():
    # An older halt closed this start by its daemon's id alone, on another socket, and the engagement was closed on it.
    # The start reads as open now (audit.reached_by), and it would have held up every install under this Knight home.
    daemon = {"name": "copy", "host": "unix:///tmp/copy.sock", "id": "test-daemon"}
    for engagement in ("eng-shut", "eng-halted"):
        start = audit.append(engagement, "call_started", {"run_id": "r1", "daemon": daemon})
        audit.append(engagement, "halt", {"halted": True, "daemons": [
            {"name": "copy", "host": daemon["host"], "reached": False, "id": None},
            {"name": "lanes", "host": "unix:///tmp/test.sock", "reached": True, "id": "test-daemon"},
        ]})
        assert [e["seq"] for e in audit.open_starts(audit.read(engagement))] == [start["seq"]]
    audit.append("eng-shut", audit.CLOSED, {"operator": "operator-1"})
    assert supply.in_use() == ["engagement eng-halted has open work: entry 0"]


# --- --accept-lock, owner answers of 2026-11-03, third set: each limit below is held by its own test ---------------


@pytest.mark.parametrize("outside", ["no_github_job", "no_anchor", "admin_mode", "refused_event", "fork", "no_marker"])
@pytest.mark.parametrize("at_terminal", [False, True], ids=["no_terminal", "terminal"])
def test_accept_lock_refuses_outside_ci_mode(monkeypatch, tmp_path, no_install, outside, at_terminal):
    # Limit (a). CI mode is what knight ci checks before it starts (ci.mode_refusal): a GitHub Actions job, named by
    # GITHUB_EVENT_NAME, whose event knight ci runs under and that no fork made, under an installed anchor with admin
    # mode off and the root-owned CI runner marker beside it. Each case lacks one part, and the exact lock hash
    # refuses, at a terminal too, recording nothing.
    holds_no_run_credential(monkeypatch)
    fork = {"pull_request": {"number": 7, "head": {"repo": {"full_name": "someone/app", "fork": True}},
                             "base": {"repo": {"full_name": "example/app", "fork": False}}}}
    if outside == "refused_event":
        github_job(monkeypatch, tmp_path, "pull_request_target")
    elif outside == "fork":
        github_job(monkeypatch, tmp_path, "pull_request", fork)
    elif outside != "no_github_job":
        github_job(monkeypatch, tmp_path)
    if outside != "no_anchor":
        anchor_installed(monkeypatch, tmp_path, admin=outside == "admin_mode")
    if outside != "no_marker":
        anchorfix.ci_runner(tmp_path, supply.screen().lock_sha256)
    shown = supply.screen()
    with pytest.raises(supply.ConsentError, match="only in CI mode") as refused:
        supply.consent(at_terminal=at_terminal, confirm=never, accept_lock=shown.lock_sha256, show=quiet)
    why = str(refused.value)
    assert "--accept-lock" in why and "nothing was recorded or installed" in why, why
    expected = {"no_github_job": "GITHUB_EVENT_NAME", "no_anchor": "no root-owned anchor", "admin_mode": "admin mode on",
                "refused_event": "pull_request_target", "fork": "fork", "no_marker": "no root-owned CI runner marker"}[outside]
    assert expected in why, why
    assert supply.tools_entries() == [] and not supply.tools_chain().exists()


def test_the_environment_and_the_anchor_alone_never_put_a_process_in_ci_mode(monkeypatch, tmp_path, no_install):
    # Any process running as the user can set GITHUB_EVENT_NAME=push and point GITHUB_EVENT_PATH at
    # an empty payload, and the owner's Mac has a root-owned anchor with admin mode off. With no run credential made
    # here, the exact lock hash still refuses: CI mode also takes the root-owned CI runner marker beside the anchor,
    # which only the CI job writes, with sudo.
    github_job(monkeypatch, tmp_path)
    anchor_installed(monkeypatch, tmp_path)
    holds_no_run_credential(monkeypatch)
    shown = supply.screen()
    with pytest.raises(supply.ConsentError, match="only in CI mode") as refused:
        supply.consent(at_terminal=False, confirm=never, accept_lock=shown.lock_sha256, show=quiet)
    why = str(refused.value)
    assert f"no root-owned CI runner marker at {tmp_path / 'etc-knight' / 'ci-runner'}" in why, why
    assert "nothing was recorded or installed" in why, why
    assert supply.tools_entries() == [] and not supply.tools_chain().exists()


def _marker_problem(monkeypatch, tmp_path, problem):
    """Leave the CI runner marker in place with one thing wrong, and return the message ci.mode_refusal must give."""
    marker = tmp_path / "etc-knight" / "ci-runner"
    if problem == "group_writable":
        anchorfix.ci_runner(tmp_path, supply.screen().lock_sha256).chmod(0o664)
        return f"{marker} is writable by its group or by everyone"
    if problem == "world_writable":
        anchorfix.ci_runner(tmp_path, supply.screen().lock_sha256).chmod(0o646)
        return f"{marker} is writable by its group or by everyone"
    if problem == "symlink":
        real = tmp_path / "elsewhere" / "ci-runner"
        real.parent.mkdir(mode=0o755)
        real.write_bytes(b"")
        real.chmod(0o644)
        marker.symlink_to(real)
        return f"{marker} is a symbolic link"
    if problem == "folder":
        marker.mkdir(mode=0o755)
        return f"{marker} is not a regular file"
    if problem == "folder_writable":
        # The marker is sound and the folder it sits in is writable by everyone. The anchor beside
        # it is read once before the folder changes and that reading is what the check gets, so only the marker's own
        # walk of the folders above it (anchor.root_owned_problem) can refuse.
        anchorfix.ci_runner(tmp_path, supply.screen().lock_sha256)
        loaded = anchor.load()
        assert loaded is not None
        monkeypatch.setattr(anchor, "load", lambda *args, **kwargs: loaded)
        marker.parent.chmod(0o757)
        return f"{Path(os.path.realpath(marker.parent))} is writable by its group or by everyone"
    if problem == "user_owned":
        # The marker this user wrote, with root back as root: the anchor is read once while this user stands in for
        # root (anchorfix.install), and that reading is what the check gets.
        anchorfix.ci_runner(tmp_path, supply.screen().lock_sha256)
        loaded = anchor.load()
        assert loaded is not None and os.getuid() != 0
        monkeypatch.setattr(anchor, "load", lambda *args, **kwargs: loaded)
        monkeypatch.setattr(anchor, "ROOT_UID", 0)
        return f"{marker} is not owned by root"
    # Another owner: a file root owns while this user stands in for root (anchorfix.install sets anchor.ROOT_UID).
    hosts = Path("/etc/hosts")
    assert hosts.is_file() and hosts.stat().st_uid == 0 and hosts.stat().st_uid != anchor.ROOT_UID
    monkeypatch.setattr(ci, "marker_path", lambda: hosts)
    return f"{Path(os.path.realpath(hosts))} is not owned by root"


@pytest.mark.parametrize("problem", ["group_writable", "world_writable", "symlink", "folder", "folder_writable",
                                     "user_owned", "other_owner"])
def test_a_ci_runner_marker_root_could_not_have_written_refuses(monkeypatch, tmp_path, no_install, problem):
    # The marker is held to the checks the anchor is held to (anchor.root_owned_problem): a
    # regular file, no symbolic link, owned by root and writable by no group and no one else. Each case breaks one,
    # under the push event and the anchor that would otherwise pass, and the flag refuses, recording nothing.
    github_job(monkeypatch, tmp_path)
    anchor_installed(monkeypatch, tmp_path)
    holds_no_run_credential(monkeypatch)
    expected = _marker_problem(monkeypatch, tmp_path, problem)
    shown = supply.screen()
    with pytest.raises(supply.ConsentError, match="only in CI mode") as refused:
        supply.consent(at_terminal=False, confirm=never, accept_lock=shown.lock_sha256, show=quiet)
    why = str(refused.value)
    assert "the CI runner marker cannot be trusted" in why and expected in why, why
    assert supply.tools_entries() == [] and not supply.tools_chain().exists()


@pytest.mark.parametrize("held", ["another_lock", "empty", "prefix", "upper_case", "two_lines"])
def test_a_ci_runner_marker_for_another_lock_hash_refuses(monkeypatch, tmp_path, no_install, held):
    # Root writes the one lock hash the marker accepts into it, and the flag consents
    # only when the flag, the marker and the lock the checkout holds now name the same hash: a marker left on a machine
    # accepts that one lock, and a lock change needs root again. A marker for another lock, or one holding anything but
    # a lock hash and at most one newline, refuses with the exact current hash as the flag and records nothing.
    github_job(monkeypatch, tmp_path)
    anchor_installed(monkeypatch, tmp_path)
    holds_no_run_credential(monkeypatch)
    shown = supply.screen()
    other = hashlib.sha256(b"another lock").hexdigest()
    marker = anchorfix.ci_runner(tmp_path, shown.lock_sha256)
    marker.write_text({"another_lock": f"{other}\n", "empty": "", "prefix": shown.lock_sha256[:63],
                       "upper_case": shown.lock_sha256.upper(), "two_lines": f"{shown.lock_sha256}\n{other}\n"}[held],
                      encoding="ascii")
    with pytest.raises(supply.ConsentError) as refused:
        supply.consent(at_terminal=False, confirm=never, accept_lock=shown.lock_sha256, show=quiet)
    why = str(refused.value)
    expected = (f"the CI runner marker {marker} names lock hash {other}, and the lock hash shown is {shown.lock_sha256}"
                if held == "another_lock" else f"the CI runner marker {marker} holds no lock hash")
    assert expected in why and "nothing was recorded or installed" in why, why
    assert supply.tools_entries() == [] and not supply.tools_chain().exists()


def test_accept_lock_takes_only_the_current_lock_hash_exactly(repo, ci_mode, no_install):
    # Limit (b): the flag must equal the SHA-256 of the lock the checkout holds now, byte for byte. A stale hash, from
    # before the nmap lock moved, refuses, and so do a prefix, a hash in upper or mixed case, and one with a space, a
    # newline or one digit more; none records anything. The current hash records a consent for it.
    before = supply.screen(repo)
    lock = json.loads((repo / "containers/nmap" / supply.LOCK).read_bytes())
    lock["artifacts"][0]["size"] = 13_000_000
    (repo / "containers/nmap" / supply.LOCK).write_bytes(supply.canonical_lock_bytes(lock))
    current = supply.screen(repo).lock_sha256
    ci_mode(current)
    assert current != before.lock_sha256 and current.upper() != current
    letter = next(n for n, c in enumerate(current) if c.isalpha())
    mixed = current[:letter] + current[letter].upper() + current[letter + 1:]
    for given in (before.lock_sha256, current[:63], current[:12], current.upper(), mixed, f" {current}", f"{current}\n",
                  f"{current}0"):
        with pytest.raises(supply.ConsentError, match="--accept-lock"):
            supply.consent(at_terminal=False, confirm=never, accept_lock=given, show=quiet, root=repo)
        assert supply.tools_entries() == [], given
    entry = supply.consent(at_terminal=False, confirm=never, accept_lock=current, show=quiet, root=repo)
    assert entry["kind"] == "tool_consent" and entry["data"]["lock_sha256"] == current
    assert supply.consented(entry, repo) == entry


def test_accept_lock_is_recorded_as_how_ci_marker_in_the_tools_chain(ci_mode, no_install):
    # A consent by the flag is a tool_consent entry with "how":
    # "ci_marker" naming the marker's path and the lock hash it holds, even with a terminal there, and nobody is asked.
    shown = supply.screen()
    entry = supply.consent(at_terminal=True, confirm=never, accept_lock=shown.lock_sha256, show=quiet)
    assert entry["kind"] == "tool_consent" and entry["engagement"] == supply.TOOLS_CHAIN_ID
    assert entry["data"]["how"] == "ci_marker" and set(entry["data"]) == ANSWER_KEYS | {"marker"}
    assert entry["data"]["marker"] == {"path": str(ci.marker_path()), "lock_sha256": shown.lock_sha256}
    assert entry["data"]["lock_sha256"] == shown.lock_sha256 and entry["data"]["screen_sha256"] == shown.screen_sha256
    assert supply.tools_entries() == [entry] and audit.verify(supply.tools_chain()) == 1
    assert supply.consented(entry) == entry


def test_a_process_that_made_a_run_credential_never_consents_by_flag(monkeypatch, ci_mode, no_install):
    # Limit (d): the run loop starts calls under a run credential (credential.RunCredential), so a process that made
    # one is the loop's, and the flag consents only from an operator command, a process that made none. supply.in_use
    # already refuses any install while a credential under the home is live; this rule holds by itself, so in_use is
    # set aside here, and it holds after the credential is revoked and its run has ended.
    shown = supply.screen()
    cred = credential.RunCredential("lab-001", {"r1"}, lambda: SCOPE, SCOPE)
    monkeypatch.setattr(supply, "in_use", lambda now=None: [])
    for _ in range(2):
        with pytest.raises(supply.ConsentError, match="only from an operator command") as refused:
            supply.consent(at_terminal=False, confirm=never, accept_lock=shown.lock_sha256, show=quiet)
        why = str(refused.value)
        assert "run r1 of engagement lab-001" in why and "nothing was recorded or installed" in why, why
        assert supply.tools_entries() == [] and not supply.tools_chain().exists()
        cred.revoke("the run ended")
        cred.end()
    # A terminal yes in the same process is the person's own answer, and the flag is the only thing refused.
    entry = supply.consent(at_terminal=True, confirm=lambda question: True, accept_lock=None, show=quiet)
    assert entry["kind"] == "tool_consent" and entry["data"]["how"] == "terminal"


def test_a_live_run_credential_another_process_made_refuses_the_flag(ci_mode, no_install):
    # Limit (d) across processes: this process made no run credential (ci_mode empties
    # credential._ISSUED), and a run loop in another process holds a live one under the same home, recorded in its
    # engagement's chain. supply.in_use sees it, so --accept-lock in CI mode refuses and records nothing.
    from datetime import UTC, datetime, timedelta

    assert credential.issued_here() == []
    shown = supply.screen()
    later = (datetime.now(UTC) + timedelta(minutes=10)).isoformat()
    audit.append("eng-loop", "credential_issue", {"run_id": "r7", "token_id": "abcd1234", "replaces": None,
                                                  "expires": later})
    with pytest.raises(supply.ConsentError, match="a tool may be in use") as refused:
        supply.consent(at_terminal=False, confirm=never, accept_lock=shown.lock_sha256, show=quiet)
    assert "engagement eng-loop has a run credential for run r7" in str(refused.value)
    assert supply.tools_entries() == [] and not supply.tools_chain().exists()


def test_a_live_run_credential_written_by_the_credential_code_refuses_the_flag(monkeypatch, ci_mode, no_install):
    # The test above writes its credential_issue entry by hand, so a change to the shape
    # credential.RunCredential writes would pass it and leave in_use blind to every real run. Here the credential code
    # writes the entry, and this process's own list of credentials is emptied after, as a run loop in another process
    # leaves it: only supply.in_use, reading the chain, can refuse the flag.
    shown = supply.screen()
    cred = credential.RunCredential("lab-001", {"r7"}, lambda: SCOPE, SCOPE)
    monkeypatch.setattr(credential, "_ISSUED", [])
    assert credential.issued_here() == []
    with pytest.raises(supply.ConsentError, match="a tool may be in use") as refused:
        supply.consent(at_terminal=False, confirm=never, accept_lock=shown.lock_sha256, show=quiet)
    assert "engagement lab-001 has a run credential for run r7 that expires at " in str(refused.value), refused.value
    assert supply.tools_entries() == [] and not supply.tools_chain().exists()
    cred.revoke("the run ended")
    cred.end()


def test_only_the_operator_command_hands_the_flag_to_consent():
    # Limit (d): knight tools install (cli._tools_install) is the one caller of supply.consent and the one place that
    # passes accept_lock, so no run loop, plan, dispatch or knight ci path can hand it a lock hash.
    callers = set()
    for path in sorted(Path(supply.__file__).parent.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for func in ast.walk(tree):
            if not isinstance(func, ast.FunctionDef):
                continue
            for node in ast.walk(func):
                if not isinstance(node, ast.Call):
                    continue
                name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", None)
                if name == "consent" or any(k.arg == "accept_lock" for k in node.keywords):
                    callers.add((path.name, func.name))
    assert callers == {("cli.py", "_tools_install")}, callers
    # Nor does any module but cli.py, or any script, write the flag as a command line word, so
    # nothing outside the operator command starts knight tools install --accept-lock as a child process. Messages
    # that name the flag in a sentence are not command line words.
    words = set()
    root = Path(supply.__file__).parents[2]
    for path in sorted([*Path(supply.__file__).parent.rglob("*.py"), *(root / "scripts").rglob("*.py")]):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and \
                    re.fullmatch(r"\s*--accept-lock(=.*)?", node.value, re.DOTALL):
                words.add((str(path.relative_to(root)), node.lineno))
    assert {name for name, _ in words} == {"src/knight/cli.py"}, words


def test_no_run_credential_an_earlier_test_made_reaches_this_module():
    # tests/test_credential.py and the run tests leave their credentials in credential._ISSUED
    # for the rest of the worker, and the autouse fixture keeps them out of every test here.
    assert credential.issued_here() == []
