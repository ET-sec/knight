"""Unbuilt editions refuse to start (MODE-01, decision 0011): only solo has code, and a `mode` line naming another edition stops every command but halt and doctor."""

import importlib
import os
import shutil
from pathlib import Path

import pytest

import sealed
from knight import audit, cli, passkey, run, scope
from test_decision import keys  # noqa: F401 - fixture
from test_run import SCAN, home, verified  # noqa: F401 - fixtures

ROOT = Path(__file__).resolve().parents[1]
UNBUILT = ("team", "enterprise")


def _operator_file(text: str) -> Path:
    home = Path(os.environ["KNIGHT_HOME"])
    home.mkdir(parents=True, exist_ok=True)
    path = home / "knight.toml"
    path.write_text(text)
    return path


def _administrator_file(tmp_path, monkeypatch, text: str) -> Path:
    # The test stands in for root: the file and its folder are owned by this user and writable by no one else.
    folder = tmp_path / "etc-knight"
    folder.mkdir(mode=0o755)
    path = folder / "knight.toml"
    path.write_text(text)
    path.chmod(0o644)
    monkeypatch.setattr(passkey, "ROOT_UID", os.getuid())
    monkeypatch.setattr(passkey, "admin_path", lambda: path)
    return path


def _refusal(message: str, path: Path, edition: str) -> None:
    assert message.startswith(f"{path}: "), message
    assert f"mode '{edition}' is not built" in message
    assert "Only solo runs" in message and 'set mode = "solo"' in message


@pytest.mark.parametrize("edition", UNBUILT)
@pytest.mark.parametrize("where", ["operator", "administrator"])
def test_team_mode_refuses_until_its_backends_exist(tmp_path, monkeypatch, capsys, keys, edition, where):
    """07's exit test: `mode = "team"` refuses, from either file, in every reader and on the command line."""
    text = f'mode = "{edition}"\n'
    path = _operator_file(text) if where == "operator" else _administrator_file(tmp_path, monkeypatch, text)
    with pytest.raises(passkey.PasskeyError) as settings_exc:
        passkey.settings()
    _refusal(str(settings_exc.value), path, edition)
    with pytest.raises(passkey.PasskeyError) as edition_exc:
        passkey.edition()
    _refusal(str(edition_exc.value), path, edition)
    # A scope signed while the file said solo does not verify once the file names an unbuilt edition.
    lab = tmp_path / "lab.yaml"
    shutil.copy(ROOT / "examples" / "scope" / "lab.yaml", lab)
    with monkeypatch.context() as solo:
        solo.setattr(passkey, "settings", lambda: passkey.Settings())
        scope.sign(lab, keys[0])
    assert cli.main(["scope", "verify", str(lab), "--pub", str(keys[1])]) == 2
    err = capsys.readouterr().err
    assert err.startswith("refuse: ") and f"mode '{edition}' is not built" in err


def test_only_solo_is_built():
    mode = importlib.import_module("knight.mode")
    assert mode.BUILT == ("solo",)
    assert mode.MODES == ("solo", "team", "enterprise")
    assert passkey.MODES is mode.MODES
    path = Path("/etc/knight/knight.toml")
    assert mode.refusal("solo", path) is None
    for edition in UNBUILT:
        why = mode.refusal(edition, path)
        assert why is not None
        _refusal(why, path, edition)


@pytest.mark.parametrize(
    "argv, func",
    [
        (["lab", "status"], "_lab_status"),
        (["tools", "list"], "_tools_list"),
        (["audit", "show", "e-mode-01"], "_audit_show"),
        (["scope", "keygen", "--private", "k", "--public", "k.pub"], "_keygen"),
    ],
)
def test_every_command_but_halt_and_doctor_refuses_under_an_unbuilt_edition(monkeypatch, capsys, argv, func):
    """Commands that never read passkey settings refuse too, before their function runs (07 threat T-165)."""
    path = _operator_file('mode = "team"\n')
    called = []
    monkeypatch.setattr(cli, func, lambda args: called.append(args) or 0)
    assert cli.main(argv) == 2
    assert called == []
    err = capsys.readouterr().err
    assert err.startswith("refuse: ")
    _refusal(err.removeprefix("refuse: ").strip(), path, "team")


def test_halt_still_works_under_an_unbuilt_edition(idle_daemons, capsys):
    """The kill switch never depends on a settings line: a bad or unbuilt mode must not keep a halt from landing."""
    audit.append("e-mode-01", "call", {})
    _operator_file('mode = "team"\n')
    assert cli.main(["halt", "e-mode-01", "--reason", "drill"]) == 0
    assert "halted e-mode-01" in capsys.readouterr().out


def test_a_library_caller_of_run_execute_refuses_under_an_unbuilt_edition(verified, home):  # noqa: F811 - fixtures
    """The module boundary: a caller that never enters cli.main, running a lab call with no approval, is refused before the gate and the refusal is recorded."""
    path = _operator_file('mode = "team"\n')

    class NoProof:
        """The owner's proof sends lookups to the configured resolvers; an unbuilt edition must refuse before any of them."""

        def attach(self, *_a, **_k):
            raise AssertionError("the owner's proof was looked up under an unbuilt edition")

        attach_address = attach

    result = run.execute(dict(SCAN), verified[0], verified[2], prover=NoProof())
    assert result.status == "refused", (result.status, result.reasons)
    (reason,) = result.reasons
    _refusal(reason, path, "team")
    assert result.record is not None and result.record.is_file()
    assert "is not built" in sealed.text(result.record)
