"""`knight tools install`: the consent screen at the command line, and every way it installs nothing.

At a terminal the person types yes; without one only `--accept-lock <sha256>` naming the lock hash the screen shows
consents. A no is recorded in the tools chain, and nothing is fetched, built or written to the machine lock without a
yes. While any engagement under the home has open work or a run credential not yet expired, the command refuses before
it asks, naming the engagement, and tries nothing again later.
"""

import builtins
import os
from datetime import UTC, datetime, timedelta

import pytest

from knight import audit, cli, supply
from test_supply_consent import ANSWER_KEYS, no_install  # noqa: F401 - a fixture, used by name


@pytest.fixture
def terminal(monkeypatch):
    monkeypatch.setattr(cli, "_at_a_terminal", lambda: True)


@pytest.fixture
def no_terminal(monkeypatch):
    monkeypatch.setattr(cli, "_at_a_terminal", lambda: False)

    def asked(prompt=""):
        pytest.fail("a person was asked without a terminal")

    monkeypatch.setattr(builtins, "input", asked)


def answer(monkeypatch, *replies):
    """input() gives each reply in turn; an EOFError reply raises it, as a closed standard input does."""
    left = list(replies)
    asked: list[str] = []

    def reply(prompt=""):
        asked.append(prompt)
        given = left.pop(0)
        if given is EOFError:
            raise EOFError
        return given

    monkeypatch.setattr(builtins, "input", reply)
    return asked


def nothing_installed() -> None:
    assert not supply.machine_lock_path().exists()
    assert not (supply.machine_lock_path().parent / supply.ARTIFACTS).exists()


@pytest.mark.parametrize("reply", ["no", "", "n", "yes please", EOFError])
def test_install_without_a_yes_fetches_and_builds_nothing(monkeypatch, capsys, terminal, no_install, reply):
    asked = answer(monkeypatch, reply)
    assert cli.main(["tools", "install"]) == 1
    out, err = capsys.readouterr()
    shown = supply.screen()
    assert shown.text in out
    assert len(asked) == 1 and "Install" in asked[0]
    assert "nothing was installed" in out
    nothing_installed()


def test_a_no_is_recorded_in_the_tools_chain_and_installs_nothing(monkeypatch, capsys, terminal, no_install):
    answer(monkeypatch, "no")
    assert cli.main(["tools", "install"]) == 1
    shown = supply.screen()
    (entry,) = supply.tools_entries()
    assert entry["kind"] == "tool_declined" and entry["engagement"] == supply.TOOLS_CHAIN_ID
    assert entry["data"] == {"lock_sha256": shown.lock_sha256, "screen_sha256": shown.screen_sha256,
                             "tools": list(shown.tools), "how": "terminal", "pid": os.getpid()}
    nothing_installed()


def test_a_yes_at_a_terminal_is_recorded_as_tool_consent(monkeypatch, capsys, terminal, no_install):
    answer(monkeypatch, "yes")
    assert cli.main(["tools", "install"]) == 0
    shown = supply.screen()
    (entry,) = supply.tools_entries()
    assert entry["kind"] == "tool_consent" and set(entry["data"]) == ANSWER_KEYS
    assert entry["data"]["lock_sha256"] == shown.lock_sha256 and entry["data"]["how"] == "terminal"
    out, _ = capsys.readouterr()
    assert f"consent recorded in {supply.tools_chain()}, entry 0, for lock hash {shown.lock_sha256}" in out


def test_accept_lock_with_another_hash_refuses(capsys, no_terminal, no_install):
    shown = supply.screen()
    other = "0" * 64
    assert cli.main(["tools", "install", "--accept-lock", other]) == 2
    out, err = capsys.readouterr()
    assert shown.text in out
    assert f"--accept-lock names {other}, and the lock hash shown is {shown.lock_sha256}" in err
    assert supply.tools_entries() == []
    assert cli.main(["tools", "install", "--accept-lock", "not-a-hash"]) == 2
    assert "64 lower-case hexadecimal digits" in capsys.readouterr().err
    assert supply.tools_entries() == []
    nothing_installed()
    # The hash shown is the one consent the flag gives.
    assert cli.main(["tools", "install", "--accept-lock", shown.lock_sha256]) == 0
    (entry,) = supply.tools_entries()
    assert entry["kind"] == "tool_consent" and entry["data"]["how"] == "flag"


def test_install_without_a_terminal_or_accept_lock_refuses(capsys, no_terminal, no_install):
    assert cli.main(["tools", "install"]) == 2
    out, err = capsys.readouterr()
    assert supply.screen().text in out
    assert "no terminal" in err and "--accept-lock" in err
    assert supply.tools_entries() == []
    nothing_installed()


@pytest.mark.parametrize("busy", ["open_work", "run_credential"])
def test_install_refuses_while_an_engagement_has_open_work(monkeypatch, capsys, terminal, no_install, busy):
    asked = answer(monkeypatch)
    if busy == "open_work":
        audit.append("eng-busy", "call_started", {"run_id": "r1", "daemon": {"name": "lanes", "host": "unix:///tmp/x.sock",
                                                                           "id": "test-daemon"}})
    else:
        expires = (datetime.now(UTC) + timedelta(minutes=10)).isoformat()
        audit.append("eng-busy", "credential_issue", {"run_id": "r1", "token_id": "abcd1234", "replaces": None,
                                                      "expires": expires})
    assert cli.main(["tools", "install"]) == 2
    out, err = capsys.readouterr()
    assert "engagement eng-busy" in err and "try again once" in err
    assert asked == [] and out == ""
    assert supply.tools_entries() == []
    assert not supply.tools_chain().exists()
    nothing_installed()
