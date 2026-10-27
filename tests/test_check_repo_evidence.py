"""scripts/check_repo.py refuses an evidence folder named anywhere under src/knight but records.py (06-build-review).

records.py is the one module that names $KNIGHT_HOME's evidence folders and
reads them through the audit chain, so a record the chain does not vouch for
is never read. A path built elsewhere is how `knight pages` and `knight
assets` came to glob runs/<run_id>/ and list any file there. The check finds
a `/` with one of the folder names on either side, and a `joinpath` or
`os.path.join` given one of them; a call that joins other names, such as
confine.py writing a config.json, is left alone.
"""

import importlib.util
from pathlib import Path

import gitrepo

REPO = Path(__file__).resolve().parents[1]
WHY = ("names an evidence folder outside src/knight/records.py; read and write records and evidence through records.py "
       "so only what the audit chain vouches for is read (docs/research/06-build-review.md)")


def load():
    spec = importlib.util.spec_from_file_location("check_repo_under_test", REPO / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def checked(root: Path, files: dict[str, str], untracked: dict[str, str] | None = None) -> list[str]:
    """check_evidence_paths over a git tree holding `files`, staged, and `untracked`, written but never staged."""
    mod = load()
    mod.ROOT = root
    gitrepo.init(root)
    (root / ".gitignore").write_text("build/\nsrc/knight/_resources/\n")
    for name, text in {**files, **(untracked or {})}.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)
    gitrepo.stage(root, ".gitignore", *files)
    errors: list[str] = []
    mod.check_evidence_paths(errors)
    return errors


# Each test below failed before its fix: the check did not exist, and run.py built two runs/ paths of its own.


def test_an_evidence_path_built_outside_records_is_an_error(tmp_path):
    body = (
        "import os\n"
        "from pathlib import Path\n"
        "\n"
        "home = Path('h')\n"
        "a = home / 'runs' / 'r1'\n"
        "b = 'evidence' / home\n"
        "c = home.joinpath('osint', 'e')\n"
        "d = os.path.join(home, 'records')\n"
        "e = home / 'raw'\n"
    )
    fine = (
        "import os\n"
        "name = 'evidence'\n"
        "kind = {'runs': 1}['runs']\n"
        "f = os.path.join('/tmp', 'config.json')\n"
        "g = Path('h') / 'plans' / 'p.json'\n"
    )
    errors = checked(tmp_path, {"src/knight/stray.py": body, "src/knight/records.py": body, "src/knight/fine.py": fine})
    assert errors == [f"src/knight/stray.py:{line}: {WHY}" for line in (5, 6, 7, 8, 9)]


def test_a_module_git_does_not_track_is_never_checked(tmp_path):
    body = "from pathlib import Path\npath = Path('h') / 'evidence'\n"
    errors = checked(tmp_path, {"src/knight/stray.py": body},
                     {"src/knight/_resources/copy.py": body, "src/knight/loose.py": body})
    assert errors == [f"src/knight/stray.py:2: {WHY}"]


def test_the_repository_names_evidence_folders_only_in_records():
    # The cases above prove the rule catches a stray path; this runs it on the tree itself, so an evidence path built
    # outside records.py fails the suite and not only check_repo in the hook.
    mod = load()
    errors: list[str] = []
    mod.check_evidence_paths(errors)
    assert errors == []
