"""tests/labimages.py: a lab job builds the tools its own live files name, and a live test that asks for another fails by
name, whatever it made of the answer. The rows are held by scripts/check_repo.py check_lab_images, at the end."""

from __future__ import annotations

import ast
import json
import os
import re
import sys
import tomllib
import types
from pathlib import Path

import gitrepo
import labimages
import livelab
import pytest
from test_check_repo_lab_list import _module

ROOT = Path(__file__).resolve().parents[1]
NODE = "tests/live/test_one.py::test_it"
MINUTES = "scripts/lab-minutes.toml"


def row(tool, folder, context="a" * 64):
    from knight import supply

    return supply.ManifestRow(tool=tool, version="1.0", lock_entry_sha256="b" * 64, context_sha256=context, tag=f"knight-{folder}:{context[:16]}",
                              image_id="sha256:" + "c" * 64, docker={"name": "default", "host": "unix:///x"}, built="2026-12-31T00:00:00+00:00")


# Where the tests below say which test runs: pytest writes its own variable anew when a test begins.
STAGED = "KNIGHT_STAGED_TEST"


@pytest.fixture
def watched(monkeypatch, tmp_path):
    """The watch over a manifest that holds nmap and zap, for a live test whose file names nmap alone."""
    from knight import supply

    held = {"nmap": row("nmap", "nmap"), "zap": row("zap", "zap")}
    monkeypatch.setattr(labimages, "LIVE", {NODE: "tests/live/test_one.py"})
    monkeypatch.setattr(labimages, "_WATCH", {})
    monkeypatch.setattr(labimages, "rows", lambda path=None: {"tests/live/test_one.py": ("nmap",)})
    monkeypatch.setattr(supply, "manifest", lambda: dict(held))
    monkeypatch.setattr(supply, "install", lambda: supply.manifest())
    monkeypatch.setattr(supply, "tool_set", supply.tool_set)  # put back when the test ends, as the two above
    labimages.watch({"nmap": "nmap", "zap": "zap", "proxy": "proxy", "playwright": "browser"}, tmp_path / "asked")
    monkeypatch.setattr(labimages, "CURRENT", STAGED)
    monkeypatch.setenv(STAGED, f"{NODE} (call)")
    yield held
    assert labimages.judge() == [], "a question was asked and not judged by the test"


def test_the_running_test_is_the_one_pytest_names(monkeypatch, request):
    assert labimages.CURRENT == "PYTEST_CURRENT_TEST" and labimages.asking() is None
    monkeypatch.setattr(labimages, "LIVE", {request.node.nodeid: "tests/live/test_one.py"})
    assert labimages.asking() == request.node.nodeid


def asked_for(tool):
    said = labimages.judge()
    assert len(said) == 1 and said[0].startswith(f"{NODE} asks for {tool}, ") and "Add " + tool in said[0], said


# (1) A live test never runs over an image its own file does not name, and never passes or skips in silence over it.


def test_the_refusal_of_a_call_is_told_and_the_test_fails_by_name(watched, monkeypatch):
    from knight import supply

    monkeypatch.setattr(supply, "locked_build", lambda *_: True)
    monkeypatch.setattr(supply, "unheld", lambda: set())
    ask = {f: supply.installed_refusal(f"build:{f}@{'a' * 64}", "sha256:" + "c" * 64) for f in ("nmap", "zap")}
    assert ask["nmap"] is None
    # zap was built in this job, by another file: held back all the same, so a file that moves takes its images along.
    assert ask["zap"] is not None and ask["zap"].startswith("tool_not_installed: ")
    asked_for("zap")


def test_the_relays_own_refusal_which_reads_like_any_policy_refusal_is_told_too(watched, monkeypatch):
    from knight import images, run, supply

    monkeypatch.setattr(images, "source_sha256", lambda *_, **__: "a" * 64)
    monkeypatch.setattr(supply, "effective_lock", lambda *_, **__: None)
    assert run.relay_installed() is False
    asked_for("proxy")


@pytest.mark.parametrize("look", [lambda m: m.get("playwright"), lambda m: "playwright" in m], ids=["get", "in"])
def test_a_look_by_the_tools_name_as_a_second_images_is_told_too(watched, look):
    from knight import supply

    assert not look(supply.manifest())
    asked_for("playwright")


def test_a_question_of_a_forked_child_is_told_too(watched):
    from knight import supply

    pid = os.fork()
    if pid == 0:
        supply.manifest().get("zap")
        os._exit(0)
    assert os.waitpid(pid, 0)[1] == 0
    asked_for("zap")


def test_a_fixture_of_the_whole_module_asks_in_the_name_of_the_test_it_is_set_up_for(watched, monkeypatch):
    from knight import supply

    monkeypatch.setenv(STAGED, f"{NODE} (setup)")
    supply.manifest().get("zap")
    asked_for("zap")


def test_a_tool_the_file_names_is_found_as_before_and_any_other_test_reads_the_manifest_as_it_is(watched, monkeypatch):
    from knight import supply

    mine = supply.manifest()
    assert mine == {"nmap": watched["nmap"]} and mine["nmap"].tag == "knight-nmap:" + "a" * 16 and json.dumps(mine["nmap"].as_dict()) == json.dumps(watched["nmap"].as_dict())
    # A look at another tag of a tool it names, as after its folder moved, is Knight's to answer and no question for a row.
    assert not any(r.tag == "knight-nmap:" + "d" * 16 for r in mine.values())
    assert supply.install() == watched, "knight tools install reads and writes the manifest as it is"
    monkeypatch.setenv(STAGED, "tests/test_unit.py::test_other (call)")
    assert supply.manifest() == watched and type(supply.manifest()) is dict


def test_the_list_of_the_tools_in_force_before_each_call_asks_for_none(watched):
    # Failed before the fix: supply.tool_set looks up every locked tool by name before each call, so a live test that ran any call failed by
    # the name of every tool its file does not name.
    from knight import supply

    said = supply.tool_set()
    assert {"nmap", "zap", "proxy"} <= set(said["tools"]) and labimages.judge() == [] and list(labimages.questions()) == []
    # It speaks for the images this test may use: the row of a tool another file had built is not in it.
    assert set(supply.manifest()) == {"nmap"}


def test_a_reading_that_asks_nothing_holds_for_its_own_thread_alone(watched, monkeypatch):
    import threading

    from knight import supply

    inside, go_on, seen = threading.Event(), threading.Event(), {}

    def slow():
        seen["install"] = dict(supply.manifest())
        inside.set()
        go_on.wait(10)

    worker = threading.Thread(target=lambda: labimages_reads(supply, slow))
    worker.start()
    assert inside.wait(10)
    try:
        supply.manifest().get("zap")
    finally:
        go_on.set()
        worker.join(10)
    assert seen["install"] == watched
    asked_for("zap")


def labimages_reads(supply, body):
    """Run `body` as knight tools install runs: marked as a reader of the whole manifest in this thread."""
    before, labimages._READING.as_ = getattr(labimages._READING, "as_", None), "whole"
    try:
        body()
    finally:
        labimages._READING.as_ = before


def test_a_fixture_that_readies_every_image_readies_its_own_files_alone(watched, monkeypatch):
    # Failed before the fix, by name in a lab job: the walled network's stand-in made ready every image a call there can run, the browser's first.
    from knight import supply

    every = ("browser", "nmap", "browser-signin", "zap", "replay", "guard")
    assert labimages.may_start(every) == ("nmap", "replay", "guard") and labimages.judge() == []
    # What it left out is still told when a test asks for it.
    supply.manifest().get("playwright")
    asked_for("playwright")
    monkeypatch.setenv(STAGED, "tests/test_unit.py::test_other (call)")
    assert labimages.may_start(every) == every


def test_the_home_of_a_live_test_holds_its_own_files_rows_alone(watched):
    from knight import supply

    whole = json.dumps({tool: r.as_dict() for tool, r in watched.items()}).encode()
    assert supply._manifest_rows("x", json.loads(labimages.own_manifest(whole))) == {"nmap": watched["nmap"]}


def test_the_session_ends_with_what_each_file_asked_for(watched):
    from knight import supply

    assert labimages.summary() == ["knight-images tests/live/test_one.py asked for none; named and not asked for: nmap"]
    assert any(r.tag == "knight-nmap:" + "a" * 16 for r in supply.manifest().values())
    assert labimages.summary() == ["knight-images tests/live/test_one.py asked for nmap"]


def test_a_file_with_no_row_and_a_tool_nobody_installs_stop_the_live_tests(monkeypatch, tmp_path_factory):
    from knight import cli

    named = {"a.py": ("nmap",), "b.py": ("zap", "nmap"), "c.py": (), "d.py": ("hammer",), "e.py": ("every",)}
    takes = {"nmap", "zap", "garak"}
    assert labimages.wanted(["a.py"], takes, named) == ({"nmap"}, []) and labimages.wanted(["a.py", "b.py"], takes, named) == ({"nmap", "zap"}, [])
    assert labimages.wanted(["c.py"], takes, named) == (set(), []) and labimages.wanted(["c.py", "e.py"], takes, named) == (takes, []) == labimages.wanted([], takes, named)
    assert "x.py has no row in [images]" in labimages.wanted(["x.py"], takes, named)[1][0] and "names hammer, which" in labimages.wanted(["d.py"], takes, named)[1][0]
    monkeypatch.setattr(labimages, "LIVE", {"tests/live/test_new.py::test_it": "tests/live/test_new.py"})
    monkeypatch.setattr(livelab, "_INSTALLED", {})
    monkeypatch.setattr(livelab, "_INSTALL_FAILED", [])
    monkeypatch.setattr(cli, "main", lambda argv: pytest.fail("the install ran"))
    for _ in range(2):
        with pytest.raises(pytest.fail.Exception, match=r"tests/live/test_new\.py has no row in \[images\]"):
            livelab.installed_tools(tmp_path_factory)


def test_a_session_whose_files_name_no_tool_starts_and_installs_once(monkeypatch, tmp_path_factory):
    # Failed before the fix: such an install writes a tools chain and no manifest, whose reading raised FileNotFoundError in every test, so a
    # file that starts no outside tool could not be run by itself.
    from knight import cli, supply

    monkeypatch.setattr(supply, "on_a_mac", lambda: False)
    monkeypatch.setattr(labimages, "LIVE", {NODE: "tests/live/test_one.py"})
    monkeypatch.setattr(labimages, "rows", lambda path=None: {"tests/live/test_one.py": ()})
    monkeypatch.setattr(labimages, "_WATCH", {})
    for name in ("_INSTALLED", "_INSTALL_FAILED", "_INSTALL_DONE"):
        monkeypatch.setattr(livelab, name, type(getattr(livelab, name))())
    for name in ("manifest", "install", "tool_set"):
        monkeypatch.setattr(supply, name, getattr(supply, name))  # what the watch replaces is put back when the test ends
    runs = []

    def main(argv):
        runs.append(argv)
        chain = supply.tools_chain()
        chain.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        chain.write_bytes(b"chain\n")
        return 0

    monkeypatch.setattr(cli, "main", main)
    assert [livelab.installed_tools(tmp_path_factory) for _ in range(2)] == [{supply.TOOLS_CHAIN: b"chain\n"}] * 2 and len(runs) == 1


# (4) The install's own road: the real command with its consent, and each tool that is built by its own step.


def test_the_install_takes_its_own_road_for_a_named_tool_and_a_result_in_words_for_any_other(monkeypatch, tmp_path_factory):
    from knight import cli, supply

    monkeypatch.setattr(supply, "on_a_mac", lambda: False)
    monkeypatch.setattr(labimages, "LIVE", {NODE: "tests/live/test_one.py"})
    monkeypatch.setattr(labimages, "rows", lambda path=None: {"tests/live/test_one.py": ("nmap",)})
    monkeypatch.setattr(livelab, "_INSTALLED", {})
    monkeypatch.setattr(livelab, "_INSTALL_FAILED", [])
    monkeypatch.setattr(livelab, "make_room", lambda tool: None)
    real, done = [], {}
    monkeypatch.setattr(supply, "_install_one", lambda listed, *rest: real.append(listed["tool"]) or {"tool": listed["tool"], "status": "installed"})

    def main(argv):
        assert argv == ["tools", "install", "--accept-lock", supply.screen().lock_sha256]
        for listed in supply.screen().tools:
            done[listed["tool"]] = supply._install_one(listed, "folders", "rows")
        return 0

    monkeypatch.setattr(cli, "main", main)
    with pytest.raises(pytest.fail.Exception, match=r"left \['nmap'\] out of the manifest"):  # the stand-in writes no manifest
        livelab.installed_tools(tmp_path_factory)
    # nmap, and the tools the install itself refuses here in its own words, go its own road.
    assert set(real) == {"nmap", *supply.screen().refused}
    other = done["zap"]
    assert other["status"] == "failed" and other["not_installable"] is True and "the test helper left it out" in other["reason"]


# (2) and (3), by reading: the rows against the job lists, the tests' own code and the tools the install takes.


@pytest.fixture
def held(tmp_path):
    """check_lab_images over a small tree: two jobs, one file each, and three tools, one of lane re alone."""
    check = _module(ROOT)
    put = {
        ".github/workflows/ci.yml": "jobs:\n" + "".join(
            f"  {job}:\n    steps:\n      - env:\n          KNIGHT_LAB_TESTS: \"1\"\n        run: python -m pytest tests/live/{file}\n" for job, file in (("lab", "test_a.py"), ("lab-2", "test_b.py"))),
        "catalog/tools.yaml": "catalog:\n  tools:\n    nmap: {lanes: [scout], status: current}\n    playwright: {lanes: [web], status: current}\n    rea: {lanes: [re], status: current}\n",
        "src/knight/binding.py": 'RESOLVER = ("scout", "nmap")\n',
        "containers/nmap/tool.lock": '{"tool": "nmap"}', "containers/browser/tool.lock": '{"tool": "playwright"}', "containers/rea/tool.lock": '{"tool": "rea"}',
        "tests/helper.py": "FOLDER = 'browser'\n\n\ndef page():\n    return FOLDER\n",
        "tests/live/test_a.py": "import os\nimport pytest\nlive = pytest.mark.skipif(os.environ.get('KNIGHT_LAB_TESTS') != '1', reason='x')\n\n\ndef scan():\n    return {'tool': 'nmap'}\n\n\n"
                                "@live\ndef test_scan():\n    scan()\n\n\ndef test_unit():\n    assert 'browser'\n",
        "tests/live/test_b.py": "import os\nimport helper\nimport pytest\npytestmark = pytest.mark.skipif(os.environ.get('KNIGHT_LAB_TESTS') != '1', reason='x')\n\n\ndef test_page():\n    helper.page()\n",
        MINUTES: '[images]\n"tests/live/test_a.py" = ["nmap"]\n"tests/live/test_b.py" = ["nmap", "playwright"]\n',
    }
    for name, text in put.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    gitrepo.init(tmp_path)
    gitrepo.stage(tmp_path, *put)

    def run(old="", new=""):
        if old:
            path = tmp_path / MINUTES
            assert old in path.read_text()
            path.write_text(path.read_text().replace(old, new))
        errors = []
        check.check_lab_images(errors, check.facts.Tree(tmp_path))
        return errors

    run.root = tmp_path
    return run


def test_rows_that_fit_pass_and_a_unit_tests_words_ask_for_no_row(held):
    assert held() == []


@pytest.mark.parametrize(("old", "new", "said"), [
    ('"tests/live/test_a.py" = ["nmap"]\n', "", "has no row for tests/live/test_a.py, which a lab job runs"),
    ("test_a.py", "test_gone.py", "has a row for tests/live/test_gone.py, which no lab job runs"),
    ('test_a.py" = ["nmap"]', 'test_a.py" = []', "test_a.py does not name nmap, which its live tests name (test_a:7)"),
    ('["nmap", "playwright"]', '["nmap"]', "test_b.py does not name playwright, which its live tests name (helper:1)"),
    # Failed before the fix, by name in a lab job: a test of nuclei whose file named nuclei alone, since each call on a lab name asks nmap's image first.
    ('["nmap", "playwright"]', '["playwright"]', "test_b.py does not name nmap, whose image looks a lab name up before a call"),
    ('test_a.py" = ["nmap"]', 'test_a.py" = ["nmap", "rea"]', "names rea, which is no tool a lab job's machine installs"),
    ('test_a.py" = ["nmap"]', 'test_a.py" = ["nmap", "nmap"]', "must be a list of tools, each once"),
    ('test_a.py" = ["nmap"]', 'test_a.py" = ["every", "nmap"]', 'or ["every"] alone'),
    ("[images]", "[pictures]", "[images] must be a table"),
], ids=["no-row", "row-for-no-file", "own-word", "a-helpers-word", "the-look-up", "mac-alone", "twice", "every-and-one", "no-table"])
def test_a_row_that_does_not_fit_is_an_error(held, old, new, said):
    assert any(said in e for e in held(old, new)), held()


@pytest.mark.parametrize(("body", "said"), [
    ("    for name in images.net_images():\n        images.ensure(name)\n", ["images.net_images"]),
    ("    for name in listed():\n        images.ready(name, daemon=1)\n", ["listed"]),
    ("    return [images.ensure(n) for _, n in images.net_images()]\n", ["images.net_images"]),
    ("    for name in set(images.net_images()) | {'x'}:\n        images.ensure(name)\n", ["set"]),
    ("    for row in images.net_images():\n        images.ensure(row[1])\n", ["images.net_images"]),
    ("    for n in listed():\n        images.ensure(name=n)\n", ["listed"]),
    ("    list(map(images.ensure, listed()))\n", ["listed"]),
    ("    for name in NAMES:\n        images.ensure(name)\n", ["images.net_images"]),
    ("    names = sorted(listed()); [images.ready(n) for n in names]\n", ["sorted"]),
    ("    for name in labimages.may_start(listed()):\n        images.ensure(name)\n", []),
    ("    names = labimages.may_start(NAMES); [images.ready(n) for n in names]\n", []),
    ("    for name in ('browser',):\n        images.ensure(name)\n", []),
    ("    for name in listed():\n        print(name)\n", []),
], ids=["knights-list", "a-helpers-list", "comprehension", "in-an-expression", "a-part-of-the-row", "by-keyword", "map", "a-modules-name", "a-functions-name", "kept-to-the-row", "kept-in-a-name", "names", "no-image"])
def test_a_list_of_images_a_live_test_computes_is_found_with_no_tool_named(held, body, said):
    # Missed before the fix: a fixture of tests/test_m3b_exit.py readied images.net_images(), the browser's first, for three files
    # whose rows had no browser, and the check read their code for names alone. A run told it, by name.
    helper = held.root / "tests/helper.py"
    helper.write_text("FOLDER = 'browser'\nNAMES = images.net_images()\n\ndef listed():\n    return images.net_images()\n\n\ndef page():\n" + body)
    found = [e for e in held() if "over a list" in e]
    assert len(found) == len(said) and all(f"over a list {call}() computes (helper:9)" in e and "test_b.py" in e for call, e in zip(said, found, strict=True)), found


HEAD = "import os\nimport pytest\nlive = pytest.mark.skipif(os.environ.get('KNIGHT_LAB_TESTS') != '1', reason='x')\n"


@pytest.mark.parametrize("text", [
    """from helper import net  # noqa: F401


@live
def test_page(request):
    request.getfixturevalue('net')
""",
    """from helper import net  # noqa: F401


@live
@pytest.mark.usefixtures('net')
def test_page():
    pass
""",
    """

@live
def test_page():
    from helper import page
    page()
""",
    """

@live
def test_page():
    import helper as h
    h.page()
""",
    """from helper import own  # noqa: F401


@live
def test_page():
    pass
""",
    """from helper import page as shown


def deeper():
    return shown()


@live
def test_page(deeper):
    pass
""",
], ids=["getfixturevalue", "usefixtures", "import-in-the-test", "module-in-the-test", "runs-by-itself", "renamed-import"])
def test_every_way_a_live_test_reaches_a_helper_is_followed(held, text):
    # The first two and the imports in a function were missed before the fix, so two files of the first lab run asked for the browser's
    # image and the check had not said so.
    (held.root / "tests/helper.py").write_text("""import pytest


def page():
    return 'browser'


@pytest.fixture
def net():
    return page()


@pytest.fixture(autouse=True)
def own():
    return page()
""")
    (held.root / "tests/live/test_b.py").write_text(HEAD + text)
    assert [e for e in held('["nmap", "playwright"]', '["nmap"]') if "does not name playwright, which its live tests name (helper:5)" in e]


def test_the_rows_name_what_the_profiles_of_the_named_calls_start():
    """The tool of a profile's own image, the first tool of a second image, and the recording relay behind it, by Knight's own
    code: a row that lacks one is found here and not first in a lab job."""
    sys.path.insert(0, str(ROOT / "scripts"))
    import livemods

    from knight import profile, relaycall, supply

    tool = {folder: name for folder, name in supply.locked_folders(ROOT).items()}
    tool |= {second: tool[first] for second, first in supply.SECOND_IMAGES.items()}
    starts = {}
    for path in sorted((ROOT / "profiles").glob("*/*.yaml")):
        name, _, which = path.stem.partition(".")
        made = profile.load(path.parent.name, name, catalog_profile=which or None)
        starts[name, which] = {tool[made.data["build"]]} & set(tool.values()) if made.data.get("build") in tool else set()
        starts[name, which] |= {relaycall.FOLDER} if profile.behind_relay(made) else set()
    assert {k for k, v in starts.items() if relaycall.FOLDER in v} >= {("api-map", "browser"), ("playwright", "workflow"), ("stealth", "crawl")}
    words = {w: w for key in starts for w in key if w}
    module = {p.stem: p for p in sorted((ROOT / "tests").rglob("*.py"), reverse=True)}
    excused = tomllib.loads((ROOT / MINUTES).read_text(encoding="utf-8"))["not_started"]
    short = {}
    for file, row in labimages.rows().items():
        said = livemods.named_by_live_tests(file, words, lambda m: module[m].read_text(encoding="utf-8") if m in module else None)
        wants = set().union(*(v for (name, which), v in starts.items() if name in said and (not which or which in said)))
        if row != (labimages.EVERY,) and (lacks := wants - set(row) - set(excused.get(file, {}))):
            short[file] = sorted(lacks)
    assert short == {}


def test_a_tool_in_no_row_is_built_by_no_job_and_is_an_error(held):
    reason = '\n[not_started."tests/live/test_b.py"]\nplaywright = "a word alone"\n'
    assert held('["nmap", "playwright"]\n', '["nmap"]\n' + reason) == [f"{MINUTES}: no row of [images] names playwright, so no lab job builds its image"]
    assert held('test_a.py" = ["nmap"]', 'test_a.py" = ["every"]') == []


@pytest.mark.parametrize(("table", "said"), [
    ('[not_started."tests/live/test_a.py"]\nnmap = "why"\n', "names nmap, which its row in [images] names too"),
    ('[not_started."tests/live/test_a.py"]\nplaywright = "why"\n', "names playwright, which none of its live tests name"),
    ('[not_started."tests/live/test_a.py"]\nnmap = " "\n', "must give a reason in words"),
    ('[not_started."tests/live/test_x.py"]\nnmap = "why"\n', "[not_started] names tests/live/test_x.py, which has no row"),
], ids=["both", "not-named", "no-reason", "no-file"])
def test_an_excuse_that_says_nothing_is_an_error(held, table, said):
    assert any(said in e for e in held('["nmap", "playwright"]\n', '["nmap", "playwright"]\n\n' + table))


def test_the_real_rows_hold_and_every_job_but_lab_builds_a_part():
    check = _module(ROOT)
    errors = []
    check.check_lab_images(errors)
    assert errors == []
    table = tomllib.loads((ROOT / MINUTES).read_text(encoding="utf-8"))
    whole = {job for job, row in table.items() if re.fullmatch(r"lab(-\d+)?", job) and any(table["images"][f] == ["every"] for f in row["modules"])}
    assert whole == {"lab"} and labimages.rows() == {f: tuple(t) for f, t in table["images"].items()}


def test_the_run_calls_the_check():
    assert "check_lab_images" in _module(ROOT).run.__code__.co_names


def test_no_unit_test_of_a_live_file_takes_a_fixture_of_the_whole_module():
    # Such a fixture asks for its tools once, in the name of the test it is first set up for, and a unit test asks for nobody: a
    # tool the file does not name would then be missed in silence by every live test after it.
    sys.path.insert(0, str(ROOT / "scripts"))
    import livemods

    taken, modules = [], sorted((ROOT / "tests").rglob("*.py"))
    for file in labimages.rows():
        tree = ast.parse((ROOT / file).read_text(encoding="utf-8"))
        made = {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}
        # A fixture a file imports from another module of tests/ is its own as much as one it defines.
        for n in tree.body:
            if isinstance(n, ast.ImportFrom) and n.module and (there := [p for p in modules if p.stem == n.module.rpartition(".")[2]]):
                theirs = {x.name: x for x in ast.parse(there[0].read_text(encoding="utf-8")).body if isinstance(x, ast.FunctionDef)}
                made |= {a.asname or a.name: theirs[a.name] for a in n.names if a.name in theirs}
        fixture = {name: ast.unparse(d) for name, n in made.items() for d in n.decorator_list if "fixture" in ast.unparse(d)}
        wide = {name for name, how in fixture.items() if "scope" in how}
        live = {n.name for n in livemods.live_functions(tree)}
        for name, node in made.items():
            if not name.startswith("test_") or name in live:
                continue
            asks = [name for name in wide if "autouse=True" in fixture[name]]
            todo, seen = [node], set()
            while todo:
                at = todo.pop()
                words = {a.arg for a in at.args.args} | {c.value for d in at.decorator_list if "usefixtures" in ast.unparse(d) for c in ast.walk(d) if isinstance(c, ast.Constant)}
                for word in words & set(fixture) - seen:
                    seen.add(word)
                    todo.append(made[word])
            taken += [f"{file}::{name} takes {word}" for word in sorted({*asks, *(seen & wide)})]
    assert taken == []


def test_the_live_tests_of_a_session_are_noted_with_their_files(monkeypatch):
    monkeypatch.setattr(labimages, "LIVE", {})
    labimages.collected([types.SimpleNamespace(nodeid="tests/a.py::test_x[1]", live=True), types.SimpleNamespace(nodeid="tests/a.py::test_y", live=False)], lambda i: i.live)
    assert labimages.LIVE == {"tests/a.py::test_x[1]": "tests/a.py"}
