
from knight import cli, run
from knight.output import terminal


def test_escape_sequences_and_overrides_become_visible():
    assert terminal("ok\x1b[2Jgone") == "ok\\x1b[2Jgone"
    assert terminal("line\roverwrite") == "line\\x0doverwrite"
    assert terminal("abc‮dcba") == "abc\\u202edcba"
    assert terminal("plain text, ünïcode") == "plain text, ünïcode"
    assert terminal(None) == ""


def test_hostile_target_names_print_inert(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    hostile = "evil\x1b]0;pwned\x07.lab.test"
    monkeypatch.setattr(run, "assets", lambda engagement, run_id: [{
        "target": hostile, "address": "10.0.0.1", "port": 80, "protocol": "tcp", "state": "open",
        "service": "http", "product": "nginx‮", "version": None, "basis": {"service": "derived"},
    }])
    assert cli.main(["assets", "lab-001", "r1"]) == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\x07" not in out and "‮" not in out
    assert "evil\\x1b]0;pwned\\x07.lab.test" in out
