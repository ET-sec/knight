"""17B's W1a: the recording relay's own image, built from sandbox/proxy/ through the supply path.

sandbox/proxy/ holds Knight's own relay, sandbox/proxy/relay.py, and its one package, h11 0.16.0, pinned by the wheel's SHA-256 and
installed with --require-hashes --only-binary=:all:. The relay is no catalog tool, so supply names it on a closed list
of its own (D8 A, `supply.IN_HOUSE`) carrying what a catalog entry would carry for the consent screen: the build
folder, the official source and the licence of what is fetched, and its place after the catalog's tools. h11 has no
attestation on PyPI, so `proxy` joins NO_IDENTITY_EXEMPT with the no-attestation reason worded for the relay.

No test here reaches the network or Docker.
"""

import hashlib
import json
import re
from pathlib import Path

import pytest

from knight import images, relaycall, run, supply
from test_supply_consent import no_install  # noqa: F401  (a fixture)
from test_supply_lock import copy_repo, replace

REPO = Path(__file__).resolve().parents[1]
PROXY = REPO / "sandbox/proxy"
# As the owner said yes to it: the exact name, the version and the wheel's hash.
H11_WHEEL = "h11-0.16.0-py3-none-any.whl"
H11_SHA256 = "63cf8bbe7522de3bf65932fda1d9c2772064ffb3dae62d55932da54b31cb6c86"
H11_URL = ("https://files.pythonhosted.org/packages/04/4b/29cac41a4d98d144bf5f6d33995617b185d14b22401f75ca86f384e87ff1/"
           + H11_WHEEL)
@pytest.fixture
def repo(tmp_path):
    return copy_repo(tmp_path / "repo")


BOUND = "build:proxy@" + "b" * 64
SENTENCE = ("proxy, Knight's own relay, installs h11 0.16.0 by pinned hash only: PyPI publishes no attestation for that "
            "release, so there is no signer to check")


def requirement_lines() -> list[str]:
    return [line for line in supply._logical_lines((PROXY / "requirements.txt").read_text(encoding="utf-8"))
            if line and not line.startswith("#")]


def test_the_relays_lock_holds_h11_by_its_exact_name_version_and_wheel_hash():
    """A lookalike, h11pro, is on PyPI, so the name is held exactly, and the hash is the wheel's."""
    assert requirement_lines() == [f"h11==0.16.0 --hash=sha256:{H11_SHA256}"]
    assert (PROXY / "requirements.in").read_text(encoding="utf-8") == "h11==0.16.0\n"
    entry = supply.read_lock("proxy", REPO)
    assert (entry["tool"], entry["folder"], entry["version"], entry["tier"]) == ("proxy", "proxy", "0.16.0", "repo")
    assert entry["signer"] == {"kind": "pypi_hash", "identity": ""} and entry["signature"] == ""
    assert entry["artifacts"] == [{"name": H11_WHEEL, "sha256": H11_SHA256, "size": 37515, "url": H11_URL}]
    # The wheel's own entries are dated 2025-04-24, the release that fixed CVE-2025-43859; the lock never takes a lower
    # version.
    assert entry["released"] == "2025-04-24"
    assert (PROXY / supply.LOCK).read_bytes() == supply.canonical_lock_bytes(entry)


def test_the_relays_image_installs_h11_by_hash_from_wheels_alone_and_runs_as_the_relays_one_user():
    lines = [line for line in supply._logical_lines((PROXY / "Dockerfile").read_text(encoding="utf-8"))
             if line and not line.startswith("#")]
    installs = [line for line in lines if "pip install" in line]
    assert len(installs) == 1
    assert ("pip install --no-cache-dir --require-hashes --only-binary=:all: -r /opt/knight/requirements.txt"
            in installs[0])
    # The base is the one every Python 3.15 image of Knight's names, egress's among them, by digest.
    egress = [line for line in supply._logical_lines((REPO / "sandbox/egress" / "Dockerfile").read_text(encoding="utf-8"))
              if line.startswith("FROM ")]
    assert [line for line in lines if line.startswith("FROM ")] == egress
    # One user constant, given as the relay container's --user and as its guard's owner.
    assert [line for line in lines if line.startswith("USER ")] == [f"USER {relaycall.UID}"]
    assert "COPY --chmod=0555 relay.py /opt/knight/relay.py" in lines
    assert lines[-1] == 'ENTRYPOINT ["/opt/knight/relay.py"]'
    # No shell and no pip are left once h11 is in.
    assert any("rm -f /usr/bin/sh /usr/bin/bash" in line for line in lines)
    assert any("pip remains in the image" in line for line in lines)


def test_the_relays_trust_row_is_pypi_hash_with_no_identity_and_proxy_is_exempt_by_name_alone():
    rows = {row.tool: row for row in supply.trust_rows(REPO)}
    row = rows["proxy"]
    assert (row.kind, row.identity, row.key_file, row.file_sha256) == ("pypi_hash", "", "", "")
    assert row.hosts == ("pypi.org", "files.pythonhosted.org")
    assert row.cooldown_days == 7 and row.second_source
    assert supply.exempt(row) and supply.unfetchable(row) is None
    # proxy is the one new name, beside the ones that were there and jwt_tool, which joined later; graphql-cop and sqlmap came after it.
    assert supply.NO_IDENTITY_EXEMPT - {"zap", "scrapling", "garak", "mcp-scan", "pyrit", "invoke-atomic",
                                        "playwright", "smugglex", "jwt_tool", "stealth", "graphql-cop", "sqlmap"} == {"proxy"}
    assert supply.EXEMPT_WORDS["proxy"] == ("installs h11 0.16.0 by pinned hash only: PyPI publishes no attestation for "
                                            "that release, so there is no signer to check")


def test_the_relays_folder_breaks_no_lock_rule_and_breaks_one_when_h11s_hash_is_missing(repo):
    assert supply.lock_problems(repo) == []
    assert supply.locked_folders(repo)["proxy"] == "proxy"
    replace(repo / "sandbox/proxy" / "requirements.txt", f" \\\n    --hash=sha256:{H11_SHA256}", "")
    found = supply.lock_problems(repo)
    assert any("sandbox/proxy/tool.lock: artifact h11-0.16.0-py3-none-any.whl is not a hash sandbox/proxy/requirements.txt pins" in f
               for f in found), found
    assert any("sandbox/proxy/requirements.txt: h11==0.16.0 is not pinned by version and hash" in f for f in found), found


def test_a_lookalike_name_in_the_relays_requirements_breaks_its_lock(repo):
    replace(repo / "sandbox/proxy" / "requirements.txt", "h11==0.16.0", "h11pro==0.16.0")
    assert any("sandbox/proxy/tool.lock: artifact h11-0.16.0-py3-none-any.whl is not a hash" in f
               for f in supply.lock_problems(repo))


def test_the_in_house_list_holds_the_relay_alone_and_no_catalog_tool_takes_its_name():
    """D8 A: a closed list of build folders that are no catalog tool, holding one entry, proxy; the gate never sees
    it. A catalog tool named proxy would take the exemption by name, so none may be."""
    assert set(supply.IN_HOUSE) == {"proxy"}
    entry = supply.IN_HOUSE["proxy"]
    assert entry == {"folder": "proxy", "what": "Knight's own relay", "package": "h11",
                     "upstream": "https://github.com/python-hyper/h11", "license": "MIT"}
    catalog = supply._catalog_tools(REPO)
    assert "proxy" not in catalog
    assert supply.locked_folders(REPO)["proxy"] == "proxy"


def test_a_catalog_tool_named_as_an_in_house_build_refuses_every_lock(repo):
    path = repo / "catalog" / "tools.yaml"
    text = path.read_text(encoding="utf-8")
    path.write_text(text.replace("\n  tools:\n", "\n  tools:\n    proxy:\n      wrapper: proxy/\n", 1), encoding="utf-8")
    assert "proxy" in supply._catalog_tools(repo)
    with pytest.raises(supply.LockError, match="catalog/tools.yaml names proxy, one of Knight's own builds"):
        supply.locked_folders(repo)
    assert any("Knight's own builds" in f for f in supply.lock_problems(repo))


def block(text: str, tool: str) -> str:
    (found,) = [b for b in text.split("\n\n") if b.startswith((f"{tool} ", f"{tool},"))]
    return found


def test_the_screen_shows_the_relay_last_with_its_package_source_licence_and_exemption(no_install):  # noqa: F811
    shown = supply.screen()
    assert [t["tool"] for t in shown.tools][-1] == "proxy"
    entry = supply.read_lock("proxy")
    assert shown.tools[-1] == {"tool": "proxy", "version": "0.16.0", "lock_entry_sha256": supply.lock_sha256(entry)}
    found = block(shown.text, "proxy")
    lines = found.split("\n")
    assert lines[0] == ("proxy, Knight's own relay, with its one package, h11 0.16.0; repository tier: the version "
                        "Knight's CI tested")
    assert "  Official source: https://github.com/python-hyper/h11" in lines
    assert "  License: MIT" in lines and "not named in the catalog" not in found
    assert "  Upstream signs: nothing Knight checks; Knight checks the hash in the lock (each wheel's SHA-256)" in lines
    assert (f"  Exempt by name: no signer identity, pinned hash only. {SENTENCE}; the install checks this lock against "
            "the pins its build folder builds from") in lines
    assert ("  Exported to knight-net: knight net images export needs proxy installed, as it needs every web tool"
            in lines)
    assert f"  Artifact {H11_WHEEL}: {H11_URL}, SHA-256 {H11_SHA256}, 37515 bytes" in lines
    # The block comes after every catalog tool's, and the lock hash covers its entry.
    assert shown.text.index(found) > max(shown.text.index(f"\n{t['tool']} ") for t in shown.tools[:-1])
    entries = {t["tool"]: supply.read_lock(folder) for folder, t in
               ((f, {"tool": tool}) for f, tool in supply.locked_folders().items())}
    assert shown.lock_sha256 == hashlib.sha256(supply.canonical_lock_bytes(entries)).hexdigest()


def test_the_consent_hash_moves_when_the_relays_lock_does(repo, no_install, monkeypatch):  # noqa: F811
    before = supply.screen(repo)
    entry = json.loads((repo / "sandbox/proxy" / supply.LOCK).read_bytes())
    entry["released"] = "2025-04-25"
    (repo / "sandbox/proxy" / supply.LOCK).write_bytes(supply.canonical_lock_bytes(entry))
    after = supply.screen(repo)
    assert after.lock_sha256 != before.lock_sha256
    assert [t for t in after.tools if t["tool"] != "proxy"] == [t for t in before.tools if t["tool"] != "proxy"]


def test_the_relays_image_is_on_the_knight_net_export_list():
    """W1a owns the export row: a browser map runs on knight-net alone, behind its relay."""
    listed = images.net_images()
    assert ("build", "proxy") in listed
    assert listed.index(("build", "proxy")) < listed.index(("build", "guard"))


def relay_row(**change) -> dict:
    context = images.source_sha256("proxy", lock=supply.effective_lock("proxy"))
    entry = supply.read_lock("proxy")
    row = {"tool": "proxy", "version": entry["version"], "lock_entry_sha256": supply.lock_sha256(entry),
           "context_sha256": context, "tag": f"knight-proxy:{context[:16]}", "image_id": "sha256:" + "1" * 64,
           "daemon": {"name": "test", "host": "unix:///knight-test/docker.sock"}, "built": "2026-12-21T00:00:00Z"}
    return {**row, **change}


def test_the_relay_is_installed_when_the_manifest_holds_its_row_at_the_folders_hash_now(monkeypatch):
    assert run.relay_installed() is False
    rows = {"proxy": supply.ManifestRow(**{("docker" if k == "daemon" else k): v for k, v in relay_row().items()})}
    monkeypatch.setattr(supply, "manifest", lambda: rows)
    assert run.relay_installed() is True
    for change in ({"context_sha256": "0" * 64}, {"tag": "knight-proxy:0000000000000000"}, {"tool": "other"}):
        moved = {"proxy": supply.ManifestRow(**{("docker" if k == "daemon" else k): v
                                                for k, v in relay_row(**change).items()})}
        monkeypatch.setattr(supply, "manifest", lambda moved=moved: moved)
        assert run.relay_installed() is False, change

    def untrusted():
        raise supply.ManifestError("the manifest is a link")

    monkeypatch.setattr(supply, "manifest", untrusted)
    assert run.relay_installed() is False


class Box:
    def __init__(self):
        self.daemon = run.daemons.Daemon("test", "unix:///knight-test/docker.sock")


def test_the_relays_image_is_looked_up_as_installed_and_a_tool_not_installed_keeps_the_relays_words(monkeypatch):
    asked = []
    monkeypatch.setattr(run, "_relay_row", lambda: object())
    monkeypatch.setattr(images, "ensure", lambda name, **kw: asked.append((name, kw)) or "knight-proxy:1234")
    assert run.relay_image(Box(), "lab-001", BOUND) == "knight-proxy:1234"
    assert [(name, kw["engagement"], kw["daemon"].name) for name, kw in asked] == [("proxy", "lab-001", "test")]

    def refuse(why):
        def ensure(name, **kw):
            raise images.NotInstalled(why)
        return ensure

    monkeypatch.setattr(images, "ensure", refuse(f"{supply.NOT_INSTALLED}: build folder proxy has no image"))
    with pytest.raises(images.NotInstalled) as raised:
        run.relay_image(Box(), "lab-001", BOUND)
    assert str(raised.value) == run.RELAY_NOT_INSTALLED
    # A manifest Knight cannot trust, or an id that moved, stays its own refusal: each is counted policy already.
    for why in (f"{supply.UNTRUSTED}: the manifest is a link", f"{supply.ID_MOVED}: the id moved"):
        monkeypatch.setattr(images, "ensure", refuse(why))
        with pytest.raises(images.NotInstalled, match=re.escape(why)):
            run.relay_image(Box(), "lab-001", BOUND)
    # With no row in the manifest no daemon is asked: the relay's own words, at once.
    monkeypatch.setattr(run, "_relay_row", lambda: None)
    monkeypatch.setattr(images, "ensure", lambda *a, **k: pytest.fail("the daemon was asked"))
    with pytest.raises(images.NotInstalled) as raised:
        run.relay_image(Box(), "lab-001", BOUND)
    assert str(raised.value) == run.RELAY_NOT_INSTALLED


def test_a_backend_with_no_daemon_of_its_own_gets_no_relay_image(monkeypatch):
    monkeypatch.setattr(run, "_relay_row", lambda: object())
    with pytest.raises(images.ImageError, match="no Docker daemon"):
        run.relay_image(object(), "lab-001", BOUND)


def test_the_relays_image_is_held_to_the_build_ref_the_calls_exec_sha256_bound(monkeypatch):
    """The relay's image is bound in exec_sha256 (binding's relay_image), so its lookup is held to it,
    and a sandbox/proxy/ folder that changed after the hash was taken refuses with SourceMoved before any container."""
    asked = []
    monkeypatch.setattr(run, "_relay_row", lambda: object())
    monkeypatch.setattr(images, "ensure", lambda name, **kw: asked.append(kw["bound"]) or "knight-proxy:1234")
    assert run.relay_image(Box(), "lab-001", "build:proxy@" + "a" * 64) == "knight-proxy:1234"
    assert asked == ["build:proxy@" + "a" * 64]
