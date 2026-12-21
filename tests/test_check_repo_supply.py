"""scripts/check_repo.py checks the trust root table, config/supply/trust.yaml, on every pull request.

`check_trust_roots` reads the table through src/knight/supply.py, the reader Knight runs, so CI and a run refuse the
same table: a key file that no longer matches its pin, a row for OPA, a key file no row names, and a third-party tool
Knight builds from a folder of its own with no row.
"""

import hashlib
import importlib.util
import shutil
from pathlib import Path

import gitrepo
import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
TABLE = "config/supply/trust.yaml"


@pytest.fixture
def check(tmp_path, monkeypatch):
    shutil.copytree(REPO / "config" / "supply", tmp_path / "config" / "supply")
    shutil.copytree(REPO / "catalog", tmp_path / "catalog")
    gitrepo.init(tmp_path)
    gitrepo.stage(tmp_path, ".")
    spec = importlib.util.spec_from_file_location("check_repo_under_test", REPO / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, "ROOT", tmp_path)

    def run() -> list[str]:
        errors: list[str] = []
        mod.check_trust_roots(errors)
        return errors

    run.root = tmp_path
    return run


def rows(root: Path, change):
    path = root / TABLE
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    change(doc["rows"])
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")


def test_the_trust_table_passes(check):
    assert check() == []


def test_a_key_file_that_does_not_match_its_pin_fails(check):
    key = check.root / "config" / "supply" / "keys" / "nmap.asc"
    pinned = hashlib.sha256(key.read_bytes()).hexdigest()
    key.write_bytes(key.read_bytes().replace(b"-----END PGP PUBLIC KEY BLOCK-----", b"-----END PGP PUBLIC KEY BLOCK-----\n"))
    got = hashlib.sha256(key.read_bytes()).hexdigest()
    assert check() == [f"{TABLE}: nmap: keys/nmap.asc has SHA-256 {got}, pinned {pinned}; a key changes only with a "
                       "Knight release that moves its pin"]


def test_an_opa_trust_row_fails(check):
    rows(check.root, lambda r: r.append({"tool": "opa", "kind": "none", "identity": "", "key_file": "", "file_sha256": "",
                                         "hosts": ["https://github.com"], "second_source": ["the release checksums"],
                                         "cooldown_days": 7}))
    assert check() == [f"{TABLE}: opa: OPA is Knight's judge, pinned by hash in src/knight/opa.py and the anchor's "
                       "[toolchain]; it moves only with a Knight release and has no trust row"]


def test_a_key_file_no_row_names_fails(check):
    (check.root / "config" / "supply" / "keys" / "extra.asc").write_text("x")
    gitrepo.stage(check.root, "config/supply/keys/extra.asc")
    assert check() == ["config/supply/keys/extra.asc: no row in config/supply/trust.yaml names it"]


def test_a_third_party_tool_with_a_build_folder_and_no_row_fails(check):
    rows(check.root, lambda r: r.remove(next(row for row in r if row["tool"] == "naabu")))
    assert check() == [f"{TABLE}: naabu is a third-party tool Knight builds from naabu/ and has no trust row"]


def test_a_row_for_a_tool_the_catalog_does_not_list_as_third_party_fails(check):
    rows(check.root, lambda r: r.append({**r[-1], "tool": "replay"}))
    assert check() == [f"{TABLE}: replay names no third-party tool in catalog/tools.yaml"]


def test_an_untracked_table_fails(check, monkeypatch):
    (check.root / TABLE).unlink()
    gitrepo.stage(check.root, TABLE)
    assert check() == [f"{TABLE}: missing or not tracked; it names how each third-party tool's upstream signs"]


def test_supply_starts_no_timer_thread_or_sudo():
    # src/knight/supply.py runs only inside a command the operator typed: it imports nothing that starts a thread, a
    # scheduler or a timer, starts no process that could outlive the command, and never names the command that asks
    # for a password to run as root.
    import ast

    source = (REPO / "src" / "knight" / "supply.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported = {alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
    imported |= {(node.module or "").split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
    assert not imported & {"threading", "sched", "_thread", "asyncio", "multiprocessing", "concurrent"}
    from_signal = {alias.name for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and node.module == "signal"
                   for alias in node.names}
    attributes = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    assert not (attributes | names | from_signal) & {"setitimer", "alarm", "Timer", "Thread", "Popen", "fork", "daemon"}
    assert "sudo" not in source.lower()


def test_a_row_for_one_of_knights_own_builds_passes_and_the_catalog_may_not_name_it(check):
    """17B's W1a (D8 A): the recording relay's row, proxy, names no catalog tool and passes, since supply.IN_HOUSE names
    it; a catalog tool of that name is refused by the lock check instead (tests/test_supply_relay.py)."""
    assert "proxy" in {row["tool"] for row in yaml.safe_load((check.root / TABLE).read_text(encoding="utf-8"))["rows"]}
    assert check() == []
    rows(check.root, lambda r: r.append({**next(row for row in r if row["tool"] == "proxy"), "tool": "relay"}))
    assert check() == [f"{TABLE}: relay names no third-party tool in catalog/tools.yaml"]
