"""The disguised crawl's image, built from
containers/stealth/ through the supply path.

containers/stealth/ builds from Microsoft's Playwright Python image, the one containers/browser/ names, by digest (P9-3 A), so the repo check
knows the folder as a browser folder by its base. That base is Playwright 1.66.1's, which carries
Chromium build 1260, so a stage of the older Playwright image gives chromium-1248, the build patchright 1.64.4 drives,
and Node's own image gives node 24.24.0, moved over patchright's own; no browser is fetched. On top it installs patchright, browserforge and the fingerprint data with every wheel
pinned by hash, from wheels alone. The driver is containers/stealth/stealth.py, and the browse profile's browse.py, whose walls it shares, is
staged into its build context from containers/browser/ (images.STAGED), so an edit to browse.py moves both images' tags.

patchright's two Linux wheels carry a PyPI attestation from Trusted Publishing (Kaliiiiiiiiii-Vinyzu/patchright-python,
workflow patchright_release.yml, environment pypi) that Knight has no Sigstore verifier to check, as Playwright's do, so
the row is pypi_hash and the tool installs exempt by name with Playwright's words.

No test here reaches the network, builds an image or runs Docker. Each failed before 2b: there was no containers/stealth/tool.lock.
"""

import hashlib
import json
from pathlib import Path

import pytest

from knight import images, supply
from test_supply_consent import no_install  # noqa: F401  (a fixture)
from test_supply_lock import copy_repo, replace

REPO = Path(__file__).resolve().parents[1]
STEALTH = REPO / "containers/stealth"
WHEELS = {
    "patchright-1.64.4-py3-none-manylinux1_x86_64.whl": (
        "a580aee16e89ef2552c67e8f388bbaf1b7d31b4b51211a1d4b584302b9feb69f", 48461604,
        "https://files.pythonhosted.org/packages/3f/66/7b5e5a2098dca0f10cfd5313c7bc6ecd95890661cdd1bd033a5186b2d42f/"),
    "patchright-1.64.4-py3-none-manylinux_2_17_aarch64.manylinux2014_aarch64.whl": (
        "93d719dd6a2921b553725611d56d53aee85f7c46d4d6eff220b71b8175ff9534", 48140667,
        "https://files.pythonhosted.org/packages/31/3b/2f5a7fea04047389c063f1a2b2a77db0d53acd2cf1d339d7b74dd4718f4f/"),
}
# The three images the Dockerfile builds from, each by its index digest: the stage
# that gives Chromium build 1248, the one patchright 1.64.4's own driver/package/browsers.json asks for (chromium and
# chromium-headless-shell 1248, 156.0.8078.4, in the wheel WHEELS pins); the stage that gives node 24.24.0; and the
# image itself, Playwright 1.66.1's base, which containers/browser/ builds from too.
CHROMIUM_STAGE = ("mcr.microsoft.com/playwright/python:v1.64.0-noble@sha256:684df257a1fa0ef3fa288239819984008f560e8f8db5b635ee9e2a50cbcd2e23",
                  "chromium-1248")
NODE_STAGE = ("node:24.24.0-bookworm-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202", "node")
BASE = "mcr.microsoft.com/playwright/python:v1.66.1-noble@sha256:1d5f6a9023d01cfbde83df74ac04bd7993bdde2ca3533ae78d1d06db8a2bc9f2"
PATCHRIGHT_BUILD = "1248"
NODE_VERSION = "v24.24.0"
# The packages the image installs, each by its exact name and version: patchright and what it needs, browserforge and
# the fingerprint data it reads, and nothing else (no playwright, no scrapling).
PACKAGES = {"apify-fingerprint-datapoints": "0.17.0", "browserforge": "1.2.4", "click": "8.5.0", "greenlet": "3.5.6",
            "patchright": "1.64.4", "pyee": "13.0.1", "typing-extensions": "4.16.0"}


@pytest.fixture
def repo(tmp_path):
    return copy_repo(tmp_path / "repo")


def lines(path: Path) -> list[str]:
    return [line for line in supply._logical_lines(path.read_text(encoding="utf-8")) if line and not line.startswith("#")]


def test_the_lock_holds_patchrights_two_linux_wheels_by_hash_size_and_address():
    entry = supply.read_lock("stealth", REPO)
    assert (entry["tool"], entry["folder"], entry["version"], entry["tier"]) == ("stealth", "stealth", "1.64.4", "repo")
    assert entry["signer"] == {"kind": "pypi_hash", "identity": ""} and entry["signature"] == ""
    assert entry["artifacts"] == [{"name": name, "sha256": sha, "size": size, "url": base + name}
                                  for name, (sha, size, base) in WHEELS.items()]
    assert entry["released"] == "2026-11-02"
    assert (STEALTH / supply.LOCK).read_bytes() == supply.canonical_lock_bytes(entry)


def test_the_requirements_pin_each_package_by_its_exact_name_version_and_hashes():
    pinned = {}
    for line in lines(STEALTH / "requirements.txt"):
        name, _, rest = line.partition("==")
        version = rest.split()[0]
        hashes = [part.removeprefix("--hash=sha256:") for part in rest.split()[1:]]
        assert hashes and all(len(h) == 64 for h in hashes), line
        pinned[name] = (version, hashes)
    assert {name: version for name, (version, _) in pinned.items()} == PACKAGES
    # Each package's hashes are the ones the crawler's lock already pins for the same version.
    crawler = {}
    for line in lines(REPO / "containers/crawler" / "requirements.txt"):
        name, _, rest = line.partition("==")
        crawler[name] = (rest.split()[0], sorted(p.removeprefix("--hash=sha256:") for p in rest.split()[1:]))
    for name, (version, hashes) in pinned.items():
        assert crawler[name] == (version, sorted(hashes)), name
    assert {sha for sha, _, _ in WHEELS.values()} <= set(pinned["patchright"][1])
    assert lines(STEALTH / "requirements.in") == ["patchright==1.64.4", "browserforge==1.2.4",
                                                  "apify-fingerprint-datapoints==0.17.0"]


def test_the_image_builds_from_browsers_base_by_digest_and_installs_from_hashed_wheels_alone():
    """Three FROM lines, the Chromium stage, the node stage and the image itself, each by digest, and
    the last one is browser's, so the two images stand on one Playwright base. Failed before:
    containers/stealth/ had one FROM, browser's old base, and no stage."""
    ours = lines(STEALTH / "Dockerfile")
    froms = [line for line in ours if line.startswith("FROM ")]
    assert froms == [f"FROM {CHROMIUM_STAGE[0]} AS {CHROMIUM_STAGE[1]}", f"FROM {NODE_STAGE[0]} AS {NODE_STAGE[1]}",
                     f"FROM {BASE}"], froms
    [browsers] = [line.removeprefix("FROM ") for line in lines(REPO / "containers/browser" / "Dockerfile") if line.startswith("FROM ")]
    assert browsers == BASE, browsers
    installs = [line for line in ours if "pip install" in line]
    assert len(installs) == 1
    assert "pip install --no-cache-dir --require-hashes --only-binary=:all: -r /opt/knight/requirements.txt" in installs[0]
    assert "COPY --chmod=0555 stealth.py /opt/knight/stealth.py" in ours
    assert "COPY --chmod=0555 browse.py /opt/knight/browse.py" in ours
    assert ours[-1] == 'ENTRYPOINT ["/opt/knight/stealth.py"]'
    assert any(line.startswith("USER 65534:65534") for line in ours)
    # No shell and no pip are left, and the browsers folder is root's alone, as in containers/browser/.
    assert any("rm -f /usr/bin/sh /usr/bin/bash" in line for line in ours)
    assert any("pip remains in the image" in line for line in ours)
    assert any("chmod -R go-w /ms-playwright" in line for line in ours)
    # The folder is a browser folder by its base, so the catalog's browser mark is held to it.
    import importlib.util

    spec = importlib.util.spec_from_file_location("check_repo_for_stealth", REPO / "scripts" / "check_repo.py")
    check_repo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(check_repo)
    assert "containers/stealth" in check_repo.browser_folders(REPO)


def test_browse_py_is_staged_into_the_build_context_so_an_edit_to_it_moves_the_tag(repo):
    # The table names the folder by its short name, and the file it stands for is containers/browser/browse.py.
    assert images.STAGED["stealth"] == (("browse.py", "browser"),)
    assert images._staged_files("stealth", repo) == {"browse.py": repo / "containers/browser/browse.py"}
    before = images.source_sha256("stealth", root=repo)
    replace(repo / "containers/browser" / "browse.py", "MAX_PAGES = 16", "MAX_PAGES = 15")
    assert images.source_sha256("stealth", root=repo) != before


def test_the_trust_row_is_pypi_hash_and_stealth_is_exempt_by_name_with_playwrights_words():
    rows = {row.tool: row for row in supply.trust_rows(REPO)}
    row = rows["stealth"]
    assert (row.kind, row.identity, row.key_file, row.file_sha256) == ("pypi_hash", "", "", "")
    assert row.hosts == ("pypi.org", "files.pythonhosted.org")
    assert row.cooldown_days == 7 and row.second_source
    assert supply.exempt(row) and supply.unfetchable(row) is None
    assert supply.NO_IDENTITY_EXEMPT - {"zap", "scrapling", "garak", "mcp-scan", "pyrit", "invoke-atomic",
                                        "jwt_tool", "playwright", "smugglex", "proxy", "graphql-cop", "sqlmap"} == {"stealth"}
    assert supply.EXEMPT_WORDS["stealth"] == supply.EXEMPT_WORDS["playwright"]


def test_the_catalog_names_stealth_as_the_wrapper_and_the_folder_breaks_no_lock_rule(repo):
    assert supply._catalog_tools(REPO)["stealth"]["wrapper"] == "stealth/"
    assert supply.locked_folders(REPO)["stealth"] == "stealth"
    assert supply.lock_problems(repo) == []
    sha = WHEELS["patchright-1.64.4-py3-none-manylinux1_x86_64.whl"][0]
    replace(repo / "containers/stealth" / "requirements.txt", f" \\\n    --hash=sha256:{sha}", "")
    found = supply.lock_problems(repo)
    assert any("containers/stealth/tool.lock: artifact patchright-1.64.4-py3-none-manylinux1_x86_64.whl is not a hash "
               "containers/stealth/requirements.txt pins" in f for f in found), found


def block(text: str, tool: str) -> str:
    (found,) = [b for b in text.split("\n\n") if b.startswith((f"{tool} ", f"{tool},"))]
    return found


def test_the_consent_screen_shows_stealth_with_its_source_licence_exemption_and_wheels(no_install):  # noqa: F811
    shown = supply.screen()
    assert "stealth" in [t["tool"] for t in shown.tools]
    entry = supply.read_lock("stealth")
    assert {"tool": "stealth", "version": "1.64.4", "lock_entry_sha256": supply.lock_sha256(entry)} in shown.tools
    found = block(shown.text, "stealth")
    assert "  Official source: https://github.com/Kaliiiiiiiiii-Vinyzu/patchright-python" in found.split("\n")
    assert "  License: Apache-2.0" in found.split("\n")
    assert (f"  Exempt by name: no signer identity, pinned hash only. stealth {supply.EXEMPT_WORDS['stealth']}; the "
            "install checks this lock against the pins its build folder builds from") in found.split("\n")
    for name, (sha, size, base) in WHEELS.items():
        assert f"  Artifact {name}: {base + name}, SHA-256 {sha}, {size} bytes" in found.split("\n")
    entries = {t["tool"]: supply.read_lock(folder) for folder, t in
               ((f, {"tool": tool}) for f, tool in supply.locked_folders().items())}
    assert shown.lock_sha256 == hashlib.sha256(supply.canonical_lock_bytes(entries)).hexdigest()


def test_dependabot_watches_the_folders_packages_and_its_base():
    """The image's bases are watched in a docker entry of its own, with Playwright's image ignored
    there, since its Chromium stage stays on v1.64.0 on purpose; the shared docker group does not hold /containers/stealth, so a
    bump of that stage cannot turn the group's pull request red. Failed before: /stealth stood in the shared
    docker entry, with nothing ignored."""
    text = (REPO / ".github" / "dependabot.yml").read_text(encoding="utf-8")
    assert "directory: /containers/stealth" in text
    import yaml

    docker = [entry for entry in yaml.safe_load(text)["updates"] if entry["package-ecosystem"] == "docker"]
    [own] = [entry for entry in docker if "/containers/stealth" in entry.get("directories", [])]
    assert own["directories"] == ["/containers/stealth"]
    assert own["ignore"] == [{"dependency-name": "playwright/python"}]
    assert (own["schedule"], own["cooldown"]) == ({"interval": "weekly"}, {"default-days": 7})
    assert "`containers/stealth/requirements.txt`" in (REPO / "docs" / "tool-freshness.md").read_text(encoding="utf-8")


def test_the_lock_is_canonical_json():
    raw = (STEALTH / supply.LOCK).read_bytes()
    assert json.loads(raw)["format"] == "knight-tool-lock/1"


def test_the_stages_give_patchrights_own_chromium_build_and_node_24_24_0_over_patchrights_node():
    """The image's base carries Chromium build 1260, and patchright 1.64.4 drives 1248
    alone. The Chromium stage gives chromium-1248 and its headless shell, the base's 1260 is removed, and node 24.24.0
    from Node's own image is moved over patchright/driver/node, so no older node stays. The build checks both itself,
    before the shells go. Failed before: there was no stage, no copy and no check."""
    ours = lines(STEALTH / "Dockerfile")
    stage = CHROMIUM_STAGE[1]
    builds = (f"chromium-{PATCHRIGHT_BUILD}", f"chromium_headless_shell-{PATCHRIGHT_BUILD}")
    assert [line for line in ours if line.startswith("COPY --from=")] == [
        *(f"COPY --from={stage} /ms-playwright/{b} /ms-playwright/{b}" for b in builds),
        f"COPY --from={NODE_STAGE[1]} --chmod=0755 /usr/local/bin/node /opt/knight/node"]
    [run] = [line for line in ours if line.startswith("RUN ")]
    steps = [step.strip() for step in run.removeprefix("RUN ").split(" && ")]
    move = 'mv -f /opt/knight/node "$pure/patchright/driver/node"'
    check_node = f'test "$("$pure/patchright/driver/node" --version)" = {NODE_VERSION}'
    removed = "rm -rf /ms-playwright/firefox-* /ms-playwright/webkit-* /ms-playwright/chromium-1260 /ms-playwright/chromium_headless_shell-1260"
    [check_builds] = [step for step in steps if "os.listdir('/ms-playwright')" in step]
    assert repr(sorted(builds)).replace('"', "'") in check_builds
    # In order: node moved over patchright's and asked its version, the base's Chromium removed, the folder checked,
    # and all of it before the folder is made root's and the shells go.
    order = [steps.index(step) for step in (move, check_node, removed, check_builds, "chmod -R go-w /ms-playwright")]
    assert order == sorted(order), steps
    assert steps.index(check_builds) < next(i for i, step in enumerate(steps) if step.startswith("rm -f /usr/bin/sh"))
