"""scripts/check_repo.py refuses an evidence folder named anywhere under src/knight but records.py (06-build-review).

records.py is the one module that names $KNIGHT_HOME's evidence folders and
reads them through the audit chain, so a record the chain does not vouch for
is never read. A path built elsewhere is how `knight pages` and `knight
assets` came to glob runs/<run_id>/ and list any file there. The check finds
a `/` with one of the folder names on either side, and a `joinpath` or
`os.path.join` given one of them; a call that joins other names, such as
confine.py writing a config.json, is left alone.

The same slice keeps tool output out of Docker's data root: every
`.argv("run", ...)` under src/knight must carry the literal pair
`"--log-driver", "none"` or the one word `"--log-driver=none"`, or
check_container_logs names the line. A call whose verb is not a literal
counts as a start when a later literal is `"--rm"` or `"-d"`.
"""

import importlib.util
from pathlib import Path

import gitrepo

REPO = Path(__file__).resolve().parents[1]
WHY = ("names an evidence folder outside src/knight/records.py; read and write records and evidence through records.py "
       "so only what the audit chain vouches for is read (docs/research/06-build-review.md)")
LOGS = ("starts a container without --log-driver none; Docker would keep its output under the daemon's data root, "
        "outside the folders records.py writes (docs/research/06-build-review.md)")


def load():
    spec = importlib.util.spec_from_file_location("check_repo_under_test", REPO / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def checked(root: Path, files: dict[str, str], untracked: dict[str, str] | None = None, check: str = "check_evidence_paths") -> list[str]:
    """`check` (check_evidence_paths unless named) over a git tree holding `files`, staged, and `untracked`, written but never staged."""
    mod = load()
    mod.ROOT = root
    gitrepo.init(root)
    (root / ".gitignore").write_text("build/\nsrc/knight/_resources/\n")
    for name, text in {**files, **(untracked or {})}.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)
    gitrepo.stage(root, ".gitignore", *files)
    errors: list[str] = []
    getattr(mod, check)(errors)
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
        "f = home / 'loot' / 'e'\n"
    )
    fine = (
        "import os\n"
        "name = 'evidence'\n"
        "kind = {'runs': 1}['runs']\n"
        "f = os.path.join('/tmp', 'config.json')\n"
    )
    errors = checked(tmp_path, {"src/knight/stray.py": body, "src/knight/records.py": body, "src/knight/fine.py": fine})
    assert errors == [f"src/knight/stray.py:{line}: {WHY}" for line in (5, 6, 7, 8, 9, 10)]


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


def test_a_container_started_with_a_log_is_an_error(tmp_path):
    # Failed before its fix: the check did not exist, and container.py and guard.py started containers with Docker's
    # default log driver. A docker run is an error unless "--log-driver", "none" sit side by side as literals.
    body = (
        "def start(daemon, name, kind):\n"
        "    a = daemon.argv('run', '--rm', '--name', name)\n"
        "    b = daemon.argv('run', '-d', '--rm', '--log-driver', 'json-file', '--name', name)\n"
        "    c = daemon.argv('run', '--rm', '--log-driver', kind, 'none')\n"
        "    d = self.daemon.argv(\n"
        "        'run', '--rm', name,\n"
        "    )\n"
    )
    fine = (
        "def start(daemon, name):\n"
        "    a = daemon.argv('run', '--rm', '--log-driver', 'none', '--name', name)\n"
        "    b = daemon.argv('run', '-d', '--rm', '--log-driver', 'none', '--name', name)\n"
        "    c = daemon.argv('exec', name, 'run')\n"
        "    d = daemon.argv('logs', name)\n"
        "    e = ['run', '--rm']\n"
    )
    errors = checked(tmp_path, {"src/knight/stray.py": body, "src/knight/fine.py": fine},
                     {"src/knight/loose.py": body}, check="check_container_logs")
    assert errors == [f"src/knight/stray.py:{line}: {LOGS}" for line in (2, 3, 4, 5)]
    # The same rule on the tree itself: every container Knight starts keeps no log.
    mod = load()
    errors = []
    mod.check_container_logs(errors)
    assert errors == []


def test_a_container_start_whose_verb_is_not_a_literal_is_still_read(tmp_path):
    # Failed before its fix: the check read only a literal "run" first and the two-word pair, so the one-word
    # "--log-driver=none" was an error and a start built from a variable or a starred head was never seen. A call
    # whose first argument is not a literal is a start when a later literal is "--rm" or "-d".
    body = (
        "def start(daemon, name, head, verb):\n"
        "    a = daemon.argv(*head, '--rm', '--name', name)\n"
        "    b = daemon.argv(verb, '-d', '--name', name)\n"
        "    c = daemon.argv(verb, '--rm', '--log-driver=json-file', name)\n"
    )
    fine = (
        "def start(daemon, name, head, verb, args):\n"
        "    a = daemon.argv('run', '--rm', '--log-driver=none', '--name', name)\n"
        "    b = daemon.argv(*head, '--rm', '--log-driver', 'none', name)\n"
        "    c = daemon.argv(verb, '-d', '--log-driver=none', name)\n"
        "    d = daemon.argv(*args)\n"
        "    e = prof.argv({}, {'x': '--rm'})\n"
        "    f = daemon.argv(verb, name, '--format', '{{json .}}')\n"
    )
    errors = checked(tmp_path, {"src/knight/stray.py": body, "src/knight/fine.py": fine}, check="check_container_logs")
    assert errors == [f"src/knight/stray.py:{line}: {LOGS}" for line in (2, 3, 4)]


# --- Each engagement's sealed store and its keys are evidence folders too ----------------------------
# Each test below failed before its fix: EVIDENCE_FOLDERS named neither folder.


def test_a_path_into_engagements_outside_records_is_refused(tmp_path):
    body = (
        "from pathlib import Path\n"
        "\n"
        "home = Path('h')\n"
        "a = home / 'engagements' / 'e.noindex'\n"
        "b = home.joinpath('e', 'keys')\n"
    )
    errors = checked(tmp_path, {"src/knight/stray.py": body, "src/knight/records.py": body})
    assert errors == [f"src/knight/stray.py:{line}: {WHY}" for line in (4, 5)]


# --- Plans are sealed, and records.py is the one plan writer and reader -----------------------------
# Failed before its fix: EVIDENCE_FOLDERS did not name the plans folder, so a module could build a path to a plan file
# and read it without the chain entry that names its plaintext hash.


def test_a_module_that_names_the_plans_folder_fails(tmp_path):
    body = (
        "import os\n"
        "from pathlib import Path\n"
        "\n"
        "home = Path('h')\n"
        "a = home / 'plans' / 'e'\n"
        "b = home.joinpath('plans', 'e')\n"
        "c = os.path.join(home, 'plans')\n"
    )
    errors = checked(tmp_path, {"src/knight/stray.py": body, "src/knight/records.py": body})
    assert errors == [f"src/knight/stray.py:{line}: {WHY}" for line in (5, 6, 7)]


# --- A source's sealed API key lives in the engagement's toolkeys folder, which only records.py names -----
# Failed before its fix: EVIDENCE_FOLDERS did not name toolkeys, so a module could build a path to a sealed tool key.


def test_a_path_into_toolkeys_outside_records_is_flagged(tmp_path):
    body = (
        "import os\n"
        "from pathlib import Path\n"
        "\n"
        "home = Path('h')\n"
        "a = home / 'toolkeys' / 'censys.key'\n"
        "b = home.joinpath('toolkeys', 'censys.key')\n"
        "c = os.path.join(home, 'toolkeys')\n"
    )
    errors = checked(tmp_path, {"src/knight/stray.py": body, "src/knight/records.py": body})
    assert errors == [f"src/knight/stray.py:{line}: {WHY}" for line in (5, 6, 7)]
