"""REA's image folder, read and never built: its Dockerfile beside the one in containers/ghidra, the driver, the profile, the lock
of its packages and the one networked step supply allows a tool from npm. What REA does in the image shows only in the image."""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from knight import supply

ROOT = Path(__file__).resolve().parents[1]
REA = ROOT / "containers/rea"
GHIDRA = ROOT / "containers/ghidra"
TREE = "/opt/rea"


def _stages(path: Path) -> dict[str, list[str]]:
    """Each stage's lines without its comments, by the stage's name; the last stage, which has none, by ''."""
    found: dict[str, list[str]] = {}
    now: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("FROM "):
            now = found.setdefault(line.split(" AS ")[1] if " AS " in line else "", [])
        if line and not line.startswith("#"):
            now.append(line)
    return found


def test_the_rea_image_holds_the_ghidra_the_ghidra_image_holds_to_the_byte() -> None:
    ours, theirs = _stages(REA / "Dockerfile"), _stages(GHIDRA / "Dockerfile")
    assert list(ours) == ["wrapper", "unpack", "natives", "packages", ""]
    # But for one place: beside an npm step each file of our own folder lands under /opt/knight (supply._npm_places), so that none
    # can come to lie over what npm installed. Ghidra's build has no such step and builds the wrapper in /src.
    for stage in ("wrapper", "unpack", "natives"):
        assert [line.replace("/opt/knight/src", "/src") for line in ours[stage]] == theirs[stage], stage
    assert ours["wrapper"][1] == "WORKDIR /opt/knight/src"
    key = "gradle-signing-key.asc"
    assert (REA / key).read_bytes() == (GHIDRA / key).read_bytes()
    # The last stage starts from the same base and takes Ghidra the same way.
    assert ours[""][0] == theirs[""][0]
    copies = [line for line in theirs[""] if line.startswith("COPY --from=") and "/opt/ghidra/" in f"{line}/"]
    assert len(copies) == 2 and [line for line in ours[""] if line in copies] == copies


def test_one_step_of_the_rea_image_has_a_network_and_the_copies_inside_reas_archive_go_right_after_it() -> None:
    # supply's own rule for a tool from npm, on this folder: the step letter for letter, every other step sealed.
    assert supply._npm_runs(REA) == [] and supply.unread_words(REA) == []
    packages = _stages(REA / "Dockerfile")["packages"]
    at = packages.index(supply.NPM_CI)
    # Node takes a package inside rea-agents before the one package-lock.json names, so none may be left there, nor any other that the
    # lock does not name. The step is run below on made-up folders.
    assert len(packages) == at + 2 and packages[at + 1].startswith('RUN --network=none ["/bin/sh", "-c", ')


@pytest.mark.parametrize("name, folders, ends", [
    ("as REA 7.2.0 is packed", ["rea-agents/node_modules/ajv"], 0),
    ("no copies inside, so packed otherwise", ["rea-agents/dist"], 1),
    ("pino without its tests, so packed otherwise", ["rea-agents/node_modules/ajv", "-pino/test"], 1),
    ("the made-up packages of pino's tests", ["rea-agents/node_modules/ajv", "pino/test/fixtures/eval/node_modules/file1.js"], 0),
    ("a copy inside pino that is none of its tests", ["rea-agents/node_modules/ajv", "pino/lib/node_modules/other"], 1),
    ("copies left deeper in", ["rea-agents/node_modules/ajv", "rea-agents/bridge/node_modules/ws"], 1),
    ("the lock's own places, one inside another and one of a scope", ["rea-agents/node_modules/ajv", "ajv/node_modules/ws", "@scope/part/node_modules/@scope/deep"], 0),
    # npm takes what an archive brings inside it and says nothing, though no lock names it.
    ("a copy inside another package", ["rea-agents/node_modules/ajv", "ajv/node_modules/other"], 1),
    ("a copy of a scope inside another package", ["rea-agents/node_modules/ajv", "ajv/node_modules/@scope/other"], 1),
    ("a copy inside a package of a scope", ["rea-agents/node_modules/ajv", "@scope/part/node_modules/other"], 1),
    ("a package beside them that the lock does not name", ["rea-agents/node_modules/ajv", "other"], 1),
    ("a name that only begins as one of the lock's does", ["rea-agents/node_modules/ajv", "aj"], 1),
])
def test_the_step_that_removes_the_copies_stops_the_build_unless_all_that_stands_is_the_locks(tmp_path: Path, name: str, folders: list[str], ends: int) -> None:
    rea, beside = tmp_path / "node_modules" / "rea-agents", tmp_path / "node_modules" / "ajv"
    own = ["pino/test"] if "-pino/test" not in folders else ["pino"]
    for folder in (*(tmp_path / "node_modules" / one for one in (*own, *folders) if not one.startswith("-")), beside, tmp_path / "node_modules" / ".bin"):
        folder.mkdir(parents=True, exist_ok=True)
    (tmp_path / "node_modules" / ".package-lock.json").write_text("{}", encoding="utf-8")
    named = ("rea-agents", "ajv", "pino", "ajv/node_modules/ws", "@scope/part", "@scope/part/node_modules/@scope/deep")
    (tmp_path / "package-lock.json").write_text(json.dumps({"packages": {"": {}, **{f"node_modules/{one}": {"version": "1.0.0"} for one in named}}}, indent=2), encoding="utf-8")
    step = _stages(REA / "Dockerfile")["packages"][-1]
    shell, flag, words = json.loads(step.removeprefix("RUN --network=none "))
    assert f"cd {TREE}/node_modules/rea-agents;" in words
    done = subprocess.run([shell, flag, words.replace(TREE, str(tmp_path))], check=False, capture_output=True, text=True, timeout=30)
    assert (done.returncode != 0) == bool(ends), (name, done.stderr)
    assert beside.is_dir() and (ends or not (rea / "node_modules").exists())


def test_no_package_the_lock_names_lies_where_the_step_removes_the_copies() -> None:
    # The step removes rea-agents/node_modules whole. A package the lock put there would go with it, and what runs would be
    # less than what the lock names.
    packages = json.loads((REA / "package-lock.json").read_text(encoding="utf-8"))["packages"]
    assert "node_modules/rea-agents" in packages
    assert [place for place in packages if place.startswith("node_modules/rea-agents/node_modules")] == []


def test_the_lock_the_days_and_the_trust_row_agree_and_a_moved_version_is_refused_by_name(tmp_path: Path) -> None:
    [row] = [row for row in supply.trust_rows(ROOT) if row.tool == "rea"]
    entry = supply.read_lock("rea", ROOT)
    assert supply.pin_problems(REA, entry, row) == []
    copy = tmp_path / "containers" / "rea"
    shutil.copytree(REA, copy)
    lock = json.loads((copy / "package-lock.json").read_text(encoding="utf-8"))
    ws = lock["packages"]["node_modules/ws"]
    held = ws["version"]
    # The version alone, and then the version with its address: the first is no longer the address's, and either way the day
    # is another version's.
    ws["version"] = "0.0.1"
    (copy / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
    # The whole lock stands in the tool's line of supply.ORDERED, so each of these says that too.
    def said() -> list[str]:
        moved, others = [], []
        for problem in supply.pin_problems(copy, entry, row):
            (moved if "supply.ORDERED holds rea by" in problem else others).append(problem)
        assert len(moved) == 1, moved
        return others

    day = (f"containers/rea/package-dates.json: node_modules/ws: gives the day of version '{held}', and package-lock.json installs '0.0.1'; "
           "read the day of that one from the registry")
    # ws is the one package Knight raises (supply.NPM_OVERRULED), so the line that raises it says so too.
    raised = f"containers/rea/package-lock.json: installs ws at 0.0.1, and supply.NPM_OVERRULED holds it at {held}"
    assert said() == [
        raised, f"containers/rea/package-lock.json: node_modules/ws: resolved {ws['resolved']} is not the address of ws 0.0.1", day]
    ws["resolved"] = ws["resolved"].replace(held, "0.0.1")
    (copy / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
    assert said() == [raised, day]


def test_the_last_stage_takes_node_alone_from_its_base_and_starts_the_driver() -> None:
    last = _stages(REA / "Dockerfile")[""]
    # Its one step is the one that takes two packages of the base away in ghidra's image too.
    [step] = [line for line in last if line.startswith(("RUN", "ADD", "SHELL"))]
    assert step in _stages(GHIDRA / "Dockerfile")[""] and " \"--purge\", " in step
    taken = [line for line in last if line.startswith("COPY --from=packages ")]
    assert taken == ["COPY --from=packages /usr/local/bin/node /usr/local/bin/node", f"COPY --from=packages {TREE} {TREE}"]
    assert last[-2] == "USER 65534:65534"
    held = yaml.safe_load((ROOT / "profiles" / "re" / "rea.static.yaml").read_text(encoding="utf-8"))
    assert json.loads(last[-1].removeprefix("ENTRYPOINT ")) == [held["binary"]]
    driver = (REA / "driver" / "driver.mjs").read_text(encoding="utf-8")
    # The places the driver names are the places the image has.
    assert 'const NODE = "/usr/local/bin/node";' in driver and f'"{TREE}/node_modules/rea-agents/scripts/rea.mjs"' in driver
    assert 'const GHIDRA = "/opt/ghidra";' in driver and "GHIDRA_INSTALL_DIR=/opt/ghidra" in " ".join(last)


def test_rea_is_asked_for_at_one_exact_version_the_one_the_profile_and_the_driver_name() -> None:
    asked = json.loads((REA / "package.json").read_text(encoding="utf-8"))
    held = yaml.safe_load((ROOT / "profiles" / "re" / "rea.static.yaml").read_text(encoding="utf-8"))
    assert asked["private"] is True and asked["dependencies"] == {"rea-agents": held["version"]}
    assert re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", held["version"])
    # One package is another version than REA asks for, and that one is past the flaw it was raised for.
    lock = json.loads((REA / "package-lock.json").read_text(encoding="utf-8"))["packages"]
    assert asked["overrides"] == {"ws": "8.23.4"} and supply.NPM_OVERRULED == {"rea": (held["version"], {"ws": "8.23.4"})}
    assert lock["node_modules/ws"]["version"] == "8.23.4" and lock["node_modules/rea-agents"]["dependencies"]["ws"] == "8.23.2"
    assert f"REA {held['version']}" in (REA / "driver" / "driver.mjs").read_text(encoding="utf-8")
