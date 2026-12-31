"""GA-305a exit clauses 1 to 3 on a clean Ubuntu runner: knight tools install shows the consent screen, installs every
debut tool on consent, and a scout call then runs on the installed nmap image against the bundled lab.

This is the only test that fetches a tool for real: nmap's tarball and its signature from nmap.org, naabu's module
through the Go module proxy and checksum database, and, through the image builds, the bases pinned by digest and
Scrapling's and Playwright's wheels by hash. It runs
with KNIGHT_LAB_TESTS=1 and Docker, in CI's `lab` job, and never on a workstation by an agent.

1. `knight tools install` with no terminal and no `--accept-lock` is the dry run: it prints the consent screen, records
   nothing, installs nothing and exits 2. The screen lists nmap, naabu, the Zed Attack Proxy (ZAP), Playwright, Scrapling,
   jwt_tool, garak, PyRIT, mcp-scan (Snyk Agent Scan), rea, ghidra, re-identify, grpcurl, smugglex, the Web Cache Vulnerability Scanner, and
   invoke-atomic (Invoke-AtomicRedTeam) and kubescape, each with its version, official source, license, what its upstream signs, its build folder
   and the lock hash, which the test reads from the screen.
2. `knight tools install --accept-lock <that hash>` consents in continuous integration (CI) mode, records one
   `tool_consent` entry with "how": "ci_marker", then one entry per tool in the tools chain. nmap (OpenPGP signature
   checked with gpgv against the pinned key), naabu (Go checksum database), grpcurl, the Web Cache Vulnerability
   Scanner and ffuf (each built from source as naabu is, their modules checked against go.sum by the Go checksum database)
   are fetched, verified, built and written to the manifest with the id the Docker daemon gives each image. ZAP,
   Playwright, Scrapling, jwt_tool, garak, mcp-scan, PyRIT, smugglex and invoke-atomic have no pinned signer identity
   yet and install exempt by name (supply.NO_IDENTITY_EXEMPT; invoke-atomic, smugglex,
   jwt_tool): each lock is held to its build folder's pins, the builds pull ZAP's and Playwright's bases
   by digest, install the wheels of Playwright, Scrapling, garak, mcp-scan and PyRIT by hash, and fetch the two release
   tarballs of smugglex, invoke-atomic's PowerShell tarball, module, technique file and Ubuntu packages, and jwt_tool's
   source archive and its requirements' files each by its SHA-256, and each `tool_installed` entry says "exempt".
   nuclei is built from its makers' Go source as naabu is, tshark is taken by its makers' signed list of hashes, and Zeek by its
   fingerprint (supply.ORDERED). Each tool of REFUSED is refused in words at the fetch stage, and nothing is fetched for it: its
   calls run in knight-re alone, on a Mac, which a lab job's machine is not, so each waits until it is asked for by name. The command exits 0.
3. A scout call (nmap) against the bundled lab, under an engagement of the test's own, runs on the installed image, and
   its chain holds a `tool_set` entry naming the lock hash before the call starts.

CI mode is what knight ci checks (ci.mode_refusal): GITHUB_EVENT_NAME an accepted event from no fork, a root-owned
anchor with admin mode off, the root-owned CI runner marker beside it (ci.marker_path), and, for `--accept-lock`, a
process that made no run credential. The lab job does not meet them on its own: it installs no anchor
(tests/conftest.py `_no_anchor` hides any anchor and marker from every test, and an anchor installed on the runner
would pin every lab test's home), its pull request event can come from a fork, and earlier lab tests in the same
pytest process make run credentials. So for the install command alone the test sets them as
tests/test_supply_consent.py `ci_mode` does: a push event with an empty payload file, the stand-in anchor of
tests/anchorfix.py pinning this test's home with admin mode off, the stand-in CI runner marker beside it, and an empty
list of run credentials made here. All of them are undone before the scout call, which runs with no anchor, as every
lab call does.
"""

from __future__ import annotations

import os
import re
import shutil
from pathlib import Path

import pytest
from opabin import needs_opa

import anchorfix
import livelab
from knight import audit, cli, credential, lab, layout, paths, run, supply

live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running",
)

# Each tool the screen lists, in catalog order, with its build folder, license and official source.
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
         # Knight's own recording relay, after the catalog's tools (17B's W1a): its source and licence are h11's.
         ("proxy", "proxy", "MIT", "https://github.com/python-hyper/h11"))
# The tools this install verifies against a pinned signer, and the ones it takes exempt by name with no identity.
VERIFIED, EXEMPT = ("nmap", "naabu", "grpcurl", "nuclei", "dnsx", "s3scanner", "subfinder", "web-cache-vulnerability-scanner", "tshark", "kubescape", "ffuf"), ("zap", "playwright", "scrapling", "jwt_tool", "garak", "mcp-scan",
                                                                                    "pyrit", "smugglex", "invoke-atomic", "zeek", "stealth", "proxy", "graphql-cop", "sqlmap")
# The screen's tools this install refuses in words, fetching and building nothing: the calls of rea, ghidra and
# re-identify run on a Mac alone, so on this Linux runner each waits until it is asked for by name.
REFUSED = ("rea", "ghidra", "re-identify")
LOCK_HASH = re.compile(r"^Lock hash: ([0-9a-f]{64})$", re.MULTILINE)


def ci_mode(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """CI mode as ci.mode_refusal reads it, for one operator command: a push event, an anchor with admin mode off that
    pins this test's home, the CI runner marker beside it, and no run credential made in this process."""
    event = tmp_path / "event.json"
    event.write_text("{}", encoding="utf-8")
    monkeypatch.setenv("GITHUB_EVENT_NAME", "push")
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))
    anchorfix.install(tmp_path, monkeypatch, anchorfix.text(paths.home(), admin="false"))
    anchorfix.ci_runner(tmp_path, supply.screen().lock_sha256)
    monkeypatch.setattr(credential, "_ISSUED", [])


@live
@needs_opa
def test_a_clean_runner_installs_every_debut_tool_on_consent_and_a_scout_call_runs_on_the_installed_image(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    assert shutil.which("gpgv"), "the runner has no gpgv, which checks nmap's OpenPGP signature"
    monkeypatch.setattr(cli, "_at_a_terminal", lambda: False)

    # 1. The dry run: the screen, nothing recorded, nothing installed.
    assert cli.main(["tools", "install"]) == 2
    out, err = capsys.readouterr()
    assert "no terminal" in err and "--accept-lock" in err, err
    for tool, folder, license_name, source in SHOWN:
        if tool in REFUSED:
            continue
        assert f"Official source: {source}" in out and f"License: {license_name}" in out, tool
        assert f"Build folder: {layout.place(folder)}/" in out, tool
    assert "You install nmap from nmap.org yourself" in out
    assert out.count("  Upstream signs: ") == len(SHOWN) - len(REFUSED) and out.count("  Not installed yet: ") == len(REFUSED)
    found = LOCK_HASH.findall(out)
    assert len(found) == 1, out
    lock_hash = found[0]
    assert supply.tools_entries() == [] and supply.manifest() == {}

    # 2. Consent by the flag in CI mode, then the install from the official sources.
    with monkeypatch.context() as ci:
        ci_mode(ci, tmp_path)
        code = cli.main(["tools", "install", "--accept-lock", lock_hash])
    out, err = capsys.readouterr()
    assert code == 0, out + err
    chain = supply.tools_entries()
    consent = chain[0]
    assert consent["kind"] == supply.CONSENT and consent["data"]["how"] == "ci_marker", consent
    assert consent["data"]["lock_sha256"] == lock_hash
    assert [t["tool"] for t in consent["data"]["tools"]] == [tool for tool, *_ in SHOWN]
    results = {e["data"]["tool"]: e for e in chain[1:]}
    assert len(chain) == 1 + len(SHOWN) and set(results) == {tool for tool, *_ in SHOWN}, chain
    for tool in (*VERIFIED, *EXEMPT):
        assert results[tool]["kind"] == supply.INSTALLED, results[tool]
    for tool in REFUSED:
        assert results[tool]["kind"] == supply.INSTALL_FAILED and results[tool]["data"]["stage"] == "fetch" and results[tool]["data"]["reason"] == supply.screen().refused[tool], results[tool]
    installed = supply.manifest()
    assert set(installed) == {*VERIFIED, *EXEMPT}
    for tool in (*VERIFIED, *EXEMPT):
        row = installed[tool]
        extra = {"exempt": supply.EXEMPT_BY_NAME} if tool in EXEMPT else {}
        assert results[tool]["data"] == row.as_dict() | extra
        # The id the daemon gives the tag now, read with a docker command of the test's own, is the manifest's.
        seen = livelab.docker("image", "inspect", "--format", "{{.Id}}", row.tag)
        assert seen.returncode == 0 and seen.stdout.strip() == row.image_id, (row.tag, seen.stderr)

    # 3. A scout call on the installed nmap image, against the bundled lab only, under an engagement of its own.
    lab.up()
    eng = livelab.engagement("tools")
    _, public, verified = livelab.signed(tmp_path, eng)
    call = {"engagement": eng, "run_id": "installed", "lane": "scout", "tool": "nmap", "target": "juice-shop.lab.test",
            "inputs": {"port_profile": "top100"}}
    result = run.execute(call, verified, public)
    assert result.status == "done", (result.status, result.reasons)
    entries = audit.entries(eng)
    kinds = [e["kind"] for e in entries]
    assert kinds.count(supply.TOOL_SET) == 1 and kinds.index(supply.TOOL_SET) < kinds.index(audit.CALL_STARTED), kinds
    tool_set = entries[kinds.index(supply.TOOL_SET)]["data"]
    assert tool_set["lock_sha256"] == lock_hash
    assert tool_set["tools"]["nmap"]["image_id"] == installed["nmap"].image_id
    assert tool_set["tools_chain"] == {"seq": chain[-1]["seq"], "hash": chain[-1]["hash"]}
    assert any(a["port"] == 3000 and a["state"] == "open" for a in run.assets(eng, "installed"))
    with capsys.disabled():
        print(f"\nGA-305a exit: lock {lock_hash[:12]}; installed {', '.join(f'{t} {installed[t].version}' for t in VERIFIED)}; "
              f"installed exempt by name {', '.join(EXEMPT)}; scout call done with tool_set at seq "
              f"{entries[kinds.index(supply.TOOL_SET)]['seq']}")
