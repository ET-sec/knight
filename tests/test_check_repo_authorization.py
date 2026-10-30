"""scripts/check_repo.py checks on the data the owner's proof bundles (config/authorization/)."""

import datetime as dt
import importlib.util
import shutil
from pathlib import Path

import gitrepo
import pytest

REPO = Path(__file__).resolve().parents[1]

# A day the bundled data was current. Its age against the real date is the scheduled
# --strict-freshness job's to report (.github/workflows/ci.yml), so these tests read
# the checker at this day and stay true on any date.
TODAY = dt.date(2026, 10, 23)


class Calendar:
    """The checker's `datetime` module, with today pinned to TODAY."""

    class date(dt.date):
        @classmethod
        def today(cls):
            return TODAY

    def __getattr__(self, name):
        return getattr(dt, name)


@pytest.fixture
def check(tmp_path, monkeypatch):
    shutil.copytree(REPO / "config" / "authorization", tmp_path / "config" / "authorization")
    shutil.copytree(REPO / "catalog", tmp_path / "catalog")
    (tmp_path / "src" / "knight").mkdir(parents=True)
    for name in ("trust.py", "doh.py"):
        if (REPO / "src" / "knight" / name).is_file():
            shutil.copy(REPO / "src" / "knight" / name, tmp_path / "src" / "knight" / name)
    gitrepo.init(tmp_path)
    gitrepo.stage(tmp_path, ".")
    spec = importlib.util.spec_from_file_location("check_repo_under_test", REPO / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, "ROOT", tmp_path)
    monkeypatch.setattr(mod, "AUTHORIZATION_DATA", tmp_path / "config" / "authorization")
    monkeypatch.setattr(mod, "dt", Calendar())

    def run(strict=False):
        errors, warnings = [], []
        mod.check_authorization_data(errors, warnings, strict)
        return errors, warnings

    run.mod = mod
    run.data = tmp_path / "config" / "authorization"
    run.root = tmp_path
    return run


def test_the_bundled_data_passes(check):
    assert check() == ([], [])


def test_a_changed_file_fails(check):
    path = check.data / "public_suffix_list.dat"
    path.write_text(path.read_text() + "evil.example\n")
    errors, _ = check()
    assert errors == ["config/authorization/public_suffix_list.dat: SHA-256 differs from config/authorization/sources.toml; record the new hash with its version and date"]


def test_a_missing_or_unlisted_file_fails(check):
    (check.data / "rdap-ipv6.json").unlink()
    (check.data / "extra.txt").write_text("x")
    gitrepo.stage(check.root, "config/authorization/extra.txt")  # tracked, so the check reads it, and still unlisted
    errors, _ = check()
    assert "config/authorization/sources.toml: [rdap_ipv6] names rdap-ipv6.json, which does not exist" in errors
    assert "config/authorization/extra.txt: not listed in config/authorization/sources.toml" in errors


def test_old_data_warns_and_fails_when_strict(check):
    sources = check.data / "sources.toml"
    old = (TODAY - dt.timedelta(days=400)).isoformat()
    sources.write_text(sources.read_text().replace('fetched = "2026-10-14"', f'fetched = "{old}"', 1))
    errors, warnings = check()
    assert errors == [] and "past the 180 day review" in warnings[0]
    errors, _ = check(strict=True)
    assert "past the 180 day review" in errors[0]


# --- 3A/2: the pins in src/knight/trust.py and the TLS context of every authority fetch ----------------------------
# Each test below failed before its fix.


def _errors(check, name):
    errors = []
    getattr(check.mod, name)(errors)
    return errors


def test_the_code_table_of_pins_equals_sources_toml(check):
    # The hashes Knight checks at run time (trust.PINNED) and the ones CI checks (sources.toml) are two copies; a
    # refresh that updated one would pass CI and refuse every lookup, or the other way round.
    assert _errors(check, "check_trust_pins") == []
    sources = check.data / "sources.toml"
    text = sources.read_text()
    real = text.split('sha256 = "', 1)[1].split('"', 1)[0]
    sources.write_text(text.replace(real, "0" * 64, 1))
    errors = _errors(check, "check_trust_pins")
    assert len(errors) == 1 and errors[0].startswith("src/knight/trust.py: PINNED gives public_suffix_list.dat SHA-256 ") and "sources.toml" in errors[0], errors
    sources.write_text(text)
    trust = check.root / "src" / "knight" / "trust.py"
    code = trust.read_text()
    trust.write_text(code.replace('    "cacert.pem":', '    "cacert-old.pem":', 1))
    gitrepo.stage(check.root, "src/knight/trust.py")
    errors = _errors(check, "check_trust_pins")
    assert "src/knight/trust.py: PINNED names cacert-old.pem, which config/authorization/sources.toml does not list" in errors, errors
    assert "src/knight/trust.py: PINNED leaves out cacert.pem, which config/authorization/sources.toml lists" in errors, errors


@pytest.mark.parametrize("call", ["ssl.create_default_context()", "ctx.load_default_certs()", "ctx.set_default_verify_paths()",
                                  "ssl._create_unverified_context()"])
def test_doh_never_calls_create_default_context(check, call):
    # Python's default trust store reads SSL_CERT_FILE and SSL_CERT_DIR (T-102); doh.py builds every authority fetch's
    # context through trust.context, and trust.py never reads the default store.
    assert _errors(check, "check_authority_tls") == []
    for name in ("doh.py", "trust.py"):
        path = check.root / "src" / "knight" / name
        code = path.read_text()
        path.write_text(code + f"\n\ndef planted(ctx):\n    return {call}\n")
        gitrepo.stage(check.root, f"src/knight/{name}")
        errors = _errors(check, "check_authority_tls")
        assert len(errors) == 1 and errors[0].startswith(f"src/knight/{name}:") and call.split("(")[0].rsplit(".", 1)[-1] in errors[0], errors
        path.write_text(code)
        gitrepo.stage(check.root, f"src/knight/{name}")
