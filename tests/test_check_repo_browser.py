"""scripts/check_repo.py check_browser_sandbox: no tracked file of a build folder, a profile or a script turns
Chromium's own sandbox off, by a command line switch or by Playwright's launch option, and each one that does is
named with its line.

And the catalog's browser_profiles mark, which the gate reads to run a browser only on knight-net, in the web lane: a
profile file that builds a browser image folder must be marked, a marked profile must build from one, and the mark
lists the tool's own profiles. A browser image folder is a build folder whose Dockerfile or Containerfile builds from
an image of Playwright's own repository (browser_folders)."""

import argparse
import datetime
import importlib.util
import shutil
from pathlib import Path

import gitrepo
import pytest
import yaml
from test_check_repo_catalog import _checker

REPO = Path(__file__).resolve().parents[1]
ARGS = argparse.Namespace(record_renders=False, strict_freshness=False)
WHY = "turns Chromium's own sandbox off; the browser launches with chromium_sandbox=True and no switch that disables it"


@pytest.fixture
def check(tmp_path, monkeypatch):
    """check_browser_sandbox over copies of containers/browser/, containers/crawler/, profiles/ and scripts/ that git tracks."""
    for d in ("containers/browser", "containers/crawler", "profiles", "scripts"):
        shutil.copytree(REPO / d, tmp_path / d)
    gitrepo.init(tmp_path)
    spec = importlib.util.spec_from_file_location("check_repo_browser_under_test", REPO / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, "ROOT", tmp_path)

    def run() -> list[str]:
        gitrepo.stage(tmp_path, ".")
        errors: list[str] = []
        mod.check_browser_sandbox(errors)
        return errors

    run.root = tmp_path
    run.mod = mod
    return run


def append(path: Path, text: str) -> int:
    """Add `text` as the last line of `path`; returns its line number."""
    old = path.read_text(encoding="utf-8")
    path.write_text(old + ("" if old.endswith("\n") else "\n") + text + "\n", encoding="utf-8")
    return len(path.read_text(encoding="utf-8").splitlines())


def test_no_sandbox_in_a_browser_file_fails_the_check(check, monkeypatch, capsys):
    assert check() == []
    root = check.root
    browse = root / "containers/browser" / "browse.py"
    at = append(browse, 'EXTRA = ["--no-sandbox"]')
    assert check() == [f"containers/browser/browse.py:{at}: --no-sandbox {WHY}"]
    browse.write_text((REPO / "containers/browser" / "browse.py").read_text(encoding="utf-8"), encoding="utf-8")
    at = append(root / "containers/browser" / "Dockerfile", 'ENV CHROMIUM_FLAGS="--disable-setuid-sandbox"')
    assert check() == [f"containers/browser/Dockerfile:{at}: --disable-setuid-sandbox {WHY}"]
    shutil.copy(REPO / "containers/browser" / "Dockerfile", root / "containers/browser" / "Dockerfile")
    # Any build folder, any profile and any script, whatever its kind of file.
    profile = sorted((root / "profiles").glob("*/*.yaml"))[0]
    p_at = append(profile, "# chromium --no-sandbox --headless")
    s_at = append(root / "scripts" / "pins.py", "# chromium --no-sandbox")
    c_at = append(root / "containers/crawler" / "crawl.py", "FLAGS = ('--disable-setuid-sandbox=1',)")
    assert check() == [f"containers/crawler/crawl.py:{c_at}: --disable-setuid-sandbox {WHY}",
                       f"{profile.relative_to(root).as_posix()}:{p_at}: --no-sandbox {WHY}",
                       f"scripts/pins.py:{s_at}: --no-sandbox {WHY}"]
    # run() runs the rule: every other check stands down, so the errors printed are these. A file git does not track
    # is not read, and the checker's own source, which names the spellings, is passed.
    (root / "containers/browser" / "draft.py").write_text('FLAGS = ["--no-sandbox"]\n', encoding="utf-8")
    for name in [n for n in vars(check.mod) if n.startswith("check_") and n != "check_browser_sandbox"]:
        monkeypatch.setattr(check.mod, name, lambda *args, **kwargs: None)
    assert check.mod.run(ARGS) == 1
    out = capsys.readouterr().out
    assert f"error: scripts/pins.py:{s_at}: --no-sandbox {WHY}" in out.splitlines()
    assert "3 errors, 0 warnings" in out


@pytest.mark.parametrize("line, spelling", [
    ("browser.launch(chromium_sandbox=False)", "chromium_sandbox=False"),
    ("browser.launch(headless=True, chromium_sandbox = False)", "chromium_sandbox = False"),
    ('options = {"chromium_sandbox": False}', '"chromium_sandbox": False'),
    ("const options = { chromiumSandbox: false };", "chromiumSandbox: false"),
    ('{"chromiumSandbox": false}', '"chromiumSandbox": false'),
])
def test_a_chromium_sandbox_false_option_fails_the_check(check, line, spelling):
    at = append(check.root / "containers/browser" / "browse.py", line)
    assert check() == [f"containers/browser/browse.py:{at}: {spelling} {WHY}"]


def test_the_sandbox_on_spellings_pass(check):
    for line in ("browser.launch(chromium_sandbox=True)", "const options = { chromiumSandbox: true };",
                 "# the sandbox is on", "NAME = 'no-sandbox-exec'"):
        append(check.root / "containers/browser" / "browse.py", line)
    assert check() == []


# --- the browser_profiles mark ------------------------------------------------------------

BROWSE = """id: playwright.browse
tool: playwright
lane: {lane}
catalog_profile: browse
class: scan
build: {build}
"""


# Playwright's entry as it stood before its browse profile shipped: three lanes, no mark, no
# one-port rule and grandfathered, so a test writes the browse profile file it asks about and no file is needed.
UNSHIPPED = {"lanes": ["web", "ai", "identity"], "class": "scan", "status": "current", "grandfathered": "M3b", "origin": "third_party",
             "wrapper": "browser/", "license": "Apache-2.0", "upstream": "https://playwright.dev", "last_reviewed": datetime.date(2026, 10, 13)}


@pytest.fixture
def marks(tmp_path, monkeypatch):
    """check_catalog over a copied catalog, profiles/ and the real containers/browser/ folder, with Playwright as it stood before
    its browse profile shipped and given a browse profile; `marks(files, **entry)` writes each profile file, sets the
    keys on Playwright's entry and returns the errors."""
    run = _checker(tmp_path, monkeypatch, ("catalog", "profiles", "docs/tools"))
    shutil.rmtree(tmp_path / "containers/browser")
    shutil.copytree(REPO / "containers/browser", tmp_path / "containers/browser")
    (tmp_path / "profiles" / "web" / "playwright.browse.yaml").unlink()
    # The grandfather list held Playwright then; the real list no longer does.
    monkeypatch.setattr(run.mod, "GRANDFATHER_CEILING", run.mod.GRANDFATHER_CEILING | {"playwright"})

    def unshipped(t, entry):
        t["playwright"] = dict(UNSHIPPED, profiles={"browse": "scan", "trace": "scan"}, **entry)

    def check(files=(), **entry):
        for rel, text in files:
            (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / rel).write_text(text, encoding="utf-8")
        gitrepo.stage(tmp_path, ".")
        return run(lambda t: unshipped(t, entry))

    def plain(edit=None):
        # The same unshipped entry with no profile file written and no mark set, and the edit, if any, on top.
        def both(t):
            unshipped(t, {})
            if edit:
                edit(t)
        return run(both)

    check.root = tmp_path
    check.mod = run.mod
    check.run = plain
    return check


def browse_file(lane="web", build="browser"):
    return (f"profiles/{lane}/playwright.browse.yaml", BROWSE.format(lane=lane, build=build))


UNMARKED = ("catalog: profiles/{lane}/playwright.browse.yaml builds containers/browser/, a browser image folder, so playwright's "
            "browser_profiles must list its catalog profile browse; the gate runs a browser only on knight-net, in the "
            "web lane")
SHAPE = "catalog: playwright browser_profiles must be a non-empty list of profiles the tool's profiles map names"


def test_the_browser_folder_is_the_one_built_from_playwrights_image(marks):
    """Today containers/browser/ alone builds from Playwright's image. containers/crawler/, which installs the playwright package but no
    browser, is not a browser folder, and a new folder built from any Playwright image, by any tag or digest, is."""
    root = marks.root
    shutil.copytree(REPO / "containers/crawler", root / "containers/crawler", dirs_exist_ok=True)
    gitrepo.stage(root, ".")
    assert marks.mod.browser_folders(root) == {"containers/browser"}
    assert marks.mod.browser_folders(REPO) == {"containers/browser"}
    (root / "headless").mkdir()
    (root / "headless" / "Containerfile").write_text("FROM mcr.microsoft.com/playwright:v1.65.0-noble@sha256:" + "a" * 64 + "\n")
    (root / "plain").mkdir()
    (root / "plain" / "Dockerfile").write_text("FROM python:3.12-slim@sha256:" + "b" * 64 + "\n")
    gitrepo.stage(root, ".")
    assert marks.mod.browser_folders(root) == {"containers/browser", "headless"}


@pytest.mark.parametrize("registry", ["MCR.Microsoft.com", "mcr.microsoft.com:443", "Mcr.Microsoft.Com:5000"])
def test_a_browser_folder_names_the_registry_as_docker_reads_it(marks, registry):
    """Docker reads a registry's host name in any case, and with a port, so each spelling of Playwright's registry
    makes a browser folder, by FROM or by COPY --from."""
    root = marks.root
    digest = "@sha256:" + "c" * 64
    (root / "shouty").mkdir()
    (root / "shouty" / "Dockerfile").write_text(f"FROM {registry}/playwright/python:v1.65.0-noble{digest}\n")
    (root / "copied").mkdir()
    (root / "copied" / "Containerfile").write_text(f"FROM python:3.12-slim{digest}\nCOPY --from={registry}/playwright{digest} /ms-playwright /ms-playwright\n")
    (root / "other").mkdir()
    (root / "other" / "Dockerfile").write_text(f"FROM {registry}/playwrightish/python{digest}\n")
    gitrepo.stage(root, ".")
    assert marks.mod.browser_folders(root) == {"containers/browser", "shouty", "copied"}


def test_an_unmarked_profile_built_from_a_browser_folder_fails_the_check(marks):
    """A new browser profile without the mark fails the repository check, not the gate."""
    assert marks() == []
    for lane in ("web", "identity"):
        assert marks([browse_file(lane)]) == [UNMARKED.format(lane=lane)]
        (marks.root / browse_file(lane)[0]).unlink()
    assert marks([browse_file()], browser_profiles=["trace"]) == [UNMARKED.format(lane="web")]
    assert marks([browse_file()], browser_profiles=["browse"]) == []
    # A profile file with no catalog profile builds the tool's one image, and no mark can name it.
    (marks.root / browse_file()[0]).unlink()
    (marks.root / "profiles/web/playwright.yaml").write_text("id: playwright\ntool: playwright\nlane: web\nclass: scan\n"
                                                              "build: browser\n", encoding="utf-8")
    gitrepo.stage(marks.root, ".")
    assert marks.run() == [
        "catalog: profiles/web/playwright.yaml builds containers/browser/, a browser image folder, so it needs a catalog_profile "
        "that playwright's browser_profiles lists; the gate runs a browser only on knight-net, in the web lane"]


def test_a_marked_profile_must_build_from_a_browser_folder(marks):
    gitrepo.stage(marks.root, ".")
    assert marks.run(lambda t: t["scrapling"].update(browser_profiles=["fetch"])) == [
        "catalog: profiles/web/scrapling.fetch.yaml builds containers/crawler/ as scrapling's browser profile fetch, and a "
        "browser profile builds from a browser image folder (containers/browser/)"]
    no_build = ("profiles/web/playwright.browse.yaml", "id: playwright.browse\ntool: playwright\nlane: web\n"
                "catalog_profile: browse\nclass: scan\n")
    assert marks([no_build], browser_profiles=["browse"]) == [
        "catalog: profiles/web/playwright.browse.yaml builds no folder as playwright's browser profile browse, and a "
        "browser profile builds from a browser image folder (containers/browser/)"]


@pytest.mark.parametrize("value", [[], "browse", ["nosuch"], ["browse", 3], {"browse": True}])
def test_browser_profiles_lists_the_tools_own_profiles(marks, value):
    assert marks(browser_profiles=value) == [SHAPE]


NULL = ("catalog: playwright browser_profiles is present and null, which the gate reads as no mark at all; list the "
        "tool's browser profiles under it or remove the key")


def test_a_browser_profiles_key_that_is_present_and_null_is_refused(marks):
    """`browser_profiles:` with nothing after it reads as
    null, and the gate reads a null mark as no mark (policy/gate_browser_test.rego
    test_a_null_browser_profiles_key_marks_nothing), so an emptied mark is refused here with a reason of its own that
    names the tool. Failed before its fix: the null fell to the reason for a mark of the wrong shape."""
    assert marks(browser_profiles=None) == [NULL]
    # The key written with nothing after it, as an editor leaves an emptied mark, is the same null.
    path = marks.root / "catalog" / "tools.yaml"
    text = path.read_text(encoding="utf-8")
    assert text.count("browser_profiles: null\n") == 1
    path.write_text(text.replace("browser_profiles: null\n", "browser_profiles:\n"), encoding="utf-8")
    assert yaml.safe_load(path.read_text(encoding="utf-8"))["catalog"]["tools"]["playwright"]["browser_profiles"] is None
    errors: list[str] = []
    marks.mod.check_catalog(errors, [], False)
    assert errors == [NULL]
    # A browser profile under an emptied mark is refused for both.
    assert marks([browse_file()], browser_profiles=None) == [NULL, UNMARKED.format(lane="web")]
    assert marks([browse_file()], browser_profiles=["browse"]) == []
    # A tool with no key at all is unmarked, and the check has nothing to say about it.
    (marks.root / browse_file()[0]).unlink()
    assert marks() == []


def test_an_osint_tool_carries_no_browser_mark(marks):
    """The gate judges an osint call through osint_checks, which hold no daemon rule. An osint source has no profiles
    (check_osint_source), so the mark can name none of its profiles and is refused."""
    errors = marks.run(lambda t: t["crtsh"].update(browser_profiles=["crtsh"]))
    assert errors == ["catalog: crtsh browser_profiles must be a non-empty list of profiles the tool's profiles map names"]


def test_the_catalog_marks_playwright_browse_and_api_map_browser_and_no_other_profile():
    """The first marked profile, playwright/browse, came with the browser profile itself; the
    second, api-map/browser, with the browser API mapper, which builds from the same folder."""
    tools = yaml.safe_load((REPO / "catalog" / "tools.yaml").read_text(encoding="utf-8"))["catalog"]["tools"]
    assert {n: t["browser_profiles"] for n, t in tools.items() if "browser_profiles" in t} == {
        "playwright": ["browse"], "api-map": ["browser"]}
