"""scripts/check_repo.py keeps knightd's writes in its commit service.

In pull request 1 of slice 2.3, src/knight/commitsvc.py is the only writer of queue.db and of every chain entry
knightd writes itself. `check_knightd_writers` holds that rule: knightd's own modules (knightd.py, intake.py,
control.py, admission.py, tokens.py and pump.py) never reach `audit.append`, `audit.halt` or `sqlite3.connect`, by
a call, a reference, an import of the name or an alias of the module, and no module but commitsvc.py opens
`queuestore.SqliteQueue` with `writer` set to anything but False. A reader of the chain, or a queue opened read only,
is left alone. Tests are not checked: they open writers of their own in their own homes.
"""

import argparse
import importlib.util
import sys
from pathlib import Path

import gitrepo

REPO = Path(__file__).resolve().parents[1]
WRITE = "{what} in a knightd module; hand the write to the commit service in src/knight/commitsvc.py, the only writer of queue.db and of knightd's chain entries"
QUEUE = "opens the queue to write outside src/knight/commitsvc.py; only the commit service writes queue.db, and every other open is read only"


def load():
    sys.path.insert(0, str(REPO / "scripts"))
    spec = importlib.util.spec_from_file_location("check_repo_knightd_under_test", REPO / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def checked(tmp_path: Path, files: dict[str, str]) -> list[str]:
    mod = load()
    mod.ROOT = tmp_path
    gitrepo.init(tmp_path)
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    gitrepo.stage(tmp_path, *files)
    errors: list[str] = []
    mod.check_knightd_writers(errors)
    return errors


def test_a_knightd_module_that_appends_to_the_chain_fails(tmp_path):
    files = {
        "src/knight/knightd.py": 'from knight import audit\n\naudit.append("e", "sched", {})\naudit.entries("e")\n',
        "src/knight/intake.py": 'import sqlite3\n\nsqlite3.connect("queue.db")\n',
        "src/knight/control.py": 'from knight.audit import entries, halt\n\nhalt("e", "drill", "me")\n',
        "src/knight/admission.py": "import knight.audit as chain\n\nwrite = chain.append\n",
        "src/knight/tokens.py": "from sqlite3 import connect as opened\n",
        "src/knight/pump.py": "from knight import audit as a\n\na.verify(path)\nfn = a.halt\n",
        # The commit service writes, a reader reads, and a module that is not knightd's is held by other rules.
        "src/knight/commitsvc.py": 'from knight import audit\n\naudit.append("e", "sched", {})\n',
        "src/knight/report.py": 'import sqlite3\nfrom knight import audit\n\naudit.append("e", "report_rendered", {})\n',
    }
    assert checked(tmp_path, files) == [
        f"src/knight/admission.py:3: {WRITE.format(what='reaches audit.append')}",
        f"src/knight/control.py:1: {WRITE.format(what='imports audit.halt')}",
        f"src/knight/intake.py:3: {WRITE.format(what='reaches sqlite3.connect')}",
        f"src/knight/knightd.py:3: {WRITE.format(what='reaches audit.append')}",
        f"src/knight/pump.py:4: {WRITE.format(what='reaches audit.halt')}",
        f"src/knight/tokens.py:1: {WRITE.format(what='imports sqlite3.connect')}",
    ]


def test_only_the_commit_service_opens_the_queue_to_write(tmp_path):
    files = {
        "src/knight/commitsvc.py": "from knight import queuestore\n\nqueuestore.SqliteQueue(p, writer=True)\n",
        "src/knight/knightd.py": ("from knight.queuestore import SqliteQueue\n\nSqliteQueue(p)\nSqliteQueue(p, writer=False)\n"
                                  "SqliteQueue(p, writer=True)\n"),
        "src/knight/cli.py": ("from knight import queuestore\n\nqueuestore.SqliteQueue(p, True)\nqueuestore.SqliteQueue(p, writer=flag)\n"
                              "queuestore.SqliteQueue(p, **options)\nqueuestore.SqliteQueue(p, False)\n"),
        "src/knight/status.py": "from knight import queuestore as q\n\nq.SqliteQueue(p, writer=1)\n",
    }
    assert checked(tmp_path, files) == [
        f"src/knight/cli.py:3: {QUEUE}",
        f"src/knight/cli.py:4: {QUEUE}",
        f"src/knight/cli.py:5: {QUEUE}",
        f"src/knight/knightd.py:5: {QUEUE}",
        f"src/knight/status.py:3: {QUEUE}",
    ]


def test_the_repository_keeps_knightd_writes_in_the_commit_service():
    errors: list[str] = []
    load().check_knightd_writers(errors)
    assert errors == []


def test_check_repo_runs_the_knightd_writer_check(tmp_path, capsys):
    mod = load()
    # Every other check stands down, so the one error printed is this check's.
    for name in [n for n in vars(mod) if n.startswith("check_") and n != "check_knightd_writers"]:
        setattr(mod, name, lambda *args, **kwargs: None)
    mod.ROOT = tmp_path
    gitrepo.init(tmp_path)
    (tmp_path / "src/knight").mkdir(parents=True)
    (tmp_path / "src/knight/knightd.py").write_text('from knight import audit\n\naudit.append("e", "sched", {})\n')
    gitrepo.stage(tmp_path, "src/knight/knightd.py")
    args = argparse.Namespace(record_renders=False, strict_freshness=False)
    assert mod.run(args) == 1
    out = capsys.readouterr().out
    assert f"error: src/knight/knightd.py:3: {WRITE.format(what='reaches audit.append')}" in out.splitlines()
    assert "1 errors, 0 warnings" in out


def test_queuestore_itself_opening_the_queue_to_write_fails(tmp_path):
    files = {
        "src/knight/queuestore.py": ("class SqliteQueue:\n    def __init__(self, path, writer=False):\n        pass\n\n\n"
                                     "SqliteQueue(p)\nSqliteQueue(p, writer=True)\n"),
    }
    assert checked(tmp_path, files) == [f"src/knight/queuestore.py:7: {QUEUE}"]


def test_the_scheduler_journal_is_a_knightd_module_and_a_security_module(tmp_path):
    # schedjournal.py holds the frames replay reads, so it may neither write the chain nor open the
    # queue's SQLite file, and mypy holds it to strict typing.
    files = {
        "src/knight/schedjournal.py": ('import sqlite3\nfrom knight import audit\n\naudit.append("e", "sched", {})\n'
                                       'sqlite3.connect("queue.db")\naudit.entries("e")\n'),
    }
    assert checked(tmp_path, files) == [
        f"src/knight/schedjournal.py:4: {WRITE.format(what='reaches audit.append')}",
        f"src/knight/schedjournal.py:5: {WRITE.format(what='reaches sqlite3.connect')}",
    ]
    assert "src/knight/schedjournal.py" in load().SECURITY_MODULES


def test_check_repo_knightd_covers_observe_py(tmp_path):
    # observe.py writes the in-flight files from knightd's worker threads, so it may neither
    # write the chain nor open the queue's SQLite file, and mypy holds it to strict typing.
    files = {
        "src/knight/observe.py": ('import sqlite3\nfrom knight import audit\n\naudit.append("e", "sched", {})\n'
                                  'sqlite3.connect("queue.db")\naudit.halt("e", "drill", "me")\naudit.entries("e")\n'),
    }
    assert checked(tmp_path, files) == [
        f"src/knight/observe.py:4: {WRITE.format(what='reaches audit.append')}",
        f"src/knight/observe.py:5: {WRITE.format(what='reaches sqlite3.connect')}",
        f"src/knight/observe.py:6: {WRITE.format(what='reaches audit.halt')}",
    ]
    assert "src/knight/observe.py" in load().SECURITY_MODULES


def test_check_repo_knightd_covers_deadman_py(tmp_path):
    # deadman.py pings the receiver from knightd's loop, so it may neither write the chain nor
    # open the queue's SQLite file, and mypy holds it to strict typing.
    files = {
        "src/knight/deadman.py": ('import sqlite3\nfrom knight import audit\n\naudit.append("e", "sched", {})\n'
                                  'sqlite3.connect("queue.db")\naudit.halt("e", "drill", "me")\naudit.entries("e")\n'),
    }
    assert checked(tmp_path, files) == [
        f"src/knight/deadman.py:4: {WRITE.format(what='reaches audit.append')}",
        f"src/knight/deadman.py:5: {WRITE.format(what='reaches sqlite3.connect')}",
        f"src/knight/deadman.py:6: {WRITE.format(what='reaches audit.halt')}",
    ]
    assert "src/knight/deadman.py" in load().SECURITY_MODULES
