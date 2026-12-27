"""`knight tools install`: the consent screen at the command line, and every way it installs nothing.

At a terminal the person types yes; without one only `--accept-lock <sha256>` naming the lock hash the screen shows
consents, and only in CI mode (tests/test_supply_consent.py holds each limit of the flag). A no is recorded in the tools chain, and nothing is fetched, built or written to the machine lock without a
yes; a yes hands the consent to the install (tests/test_supply_install.py). While any engagement under the home has
open work or a run credential not yet expired, the command refuses before it asks, naming the engagement, and tries
nothing again later.

`knight tools lock-hash` prints the lock hash that screen shows and `--accept-lock` takes, alone on one line, and
exits non-zero when the screen cannot be read; CI's lab job writes the CI runner marker from it.
"""

import builtins
import io
import dataclasses
import json
import os
import re
from datetime import UTC, datetime, timedelta

import pytest

from knight import audit, cli, credential, eventlog, events, passkey, paths, supply
from test_supply_consent import (  # noqa: F401 - fixtures, used by name
    ANSWER_KEYS,
    _no_run_credential_left_by_another_test,
    _outside_github_actions,
    ci_mode,
    holds_no_run_credential,
    no_install,
)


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


INSTALLED = {"status": "installed", "tool": "nmap", "version": "7.993", "tag": "knight-nmap:" + "a" * 16,
             "image_id": "sha256:" + "b" * 64}
NOT_YET = {"status": "failed", "not_installable": True, "tool": "zap", "version": "2.17.0", "stage": "fetch",
           "reason": "Knight pins no identity for zap's upstream"}


def stand_in_install(monkeypatch, *results):
    """supply.install as a stand-in that keeps each consent it is given and returns `results`; tests/test_supply_install.py
    tests the install itself."""
    given = []
    monkeypatch.setattr(supply, "install", lambda entry, root=None, *, docker, today=None, step=None: given.append(entry) or list(results))
    return given


def nothing_installed() -> None:
    assert not supply.machine_lock_path().exists()
    assert not (supply.machine_lock_path().parent / supply.ARTIFACTS).exists()


@pytest.mark.parametrize("reply", ["no", "", "n", "y", "yes please", EOFError])
def test_install_without_a_yes_fetches_and_builds_nothing(monkeypatch, capsys, terminal, no_install, reply):
    asked = answer(monkeypatch, reply)
    assert cli.main(["tools", "install"]) == 1
    out, err = capsys.readouterr()
    shown = supply.screen()
    assert shown.text in out
    # It asks for one word and takes that word alone: it asked for yes, showed [y/N], and took y as well.
    assert len(asked) == 1 and "Install" in asked[0] and asked[0].endswith("? Type yes to allow it: ") and "y/N" not in asked[0]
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
    given = stand_in_install(monkeypatch, INSTALLED, NOT_YET)
    assert cli.main(["tools", "install"]) == 0
    shown = supply.screen()
    (entry,) = supply.tools_entries()
    assert entry["kind"] == "tool_consent" and set(entry["data"]) == ANSWER_KEYS
    assert entry["data"]["lock_sha256"] == shown.lock_sha256 and entry["data"]["how"] == "terminal"
    out, _ = capsys.readouterr()
    assert f"consent recorded in {supply.tools_chain()}, entry 0, for lock hash {shown.lock_sha256}" in out
    # The consent goes to the install, and each tool's result is printed; one the screen named as not installable
    # yet does not fail the command.
    assert given == [entry]
    assert f"nmap 7.993: installed as knight-nmap:{'a' * 16}, image sha256:{'b' * 12}" in out
    assert "zap 2.17.0: not installed, at the fetch stage: Knight pins no identity for zap's upstream" in out
    assert f"the image ids are recorded in {supply.manifest_path()}" in out
    # Any other failure fails the command, and the tools that installed stay installed.
    failed = {"status": "failed", "not_installable": False, "tool": "naabu", "version": "2.7.0", "stage": "build",
              "reason": "cannot build naabu: no network"}
    answer(monkeypatch, "yes")
    stand_in_install(monkeypatch, INSTALLED, failed)
    assert cli.main(["tools", "install"]) == 1
    assert "naabu 2.7.0: not installed, at the build stage: cannot build naabu: no network" in capsys.readouterr().out


def test_accept_lock_with_another_hash_refuses(monkeypatch, capsys, no_terminal, ci_mode, no_install):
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
    given = stand_in_install(monkeypatch, INSTALLED)
    assert cli.main(["tools", "install", "--accept-lock", shown.lock_sha256]) == 0
    (entry,) = supply.tools_entries()
    assert entry["kind"] == "tool_consent" and entry["data"]["how"] == "ci_marker"
    assert given == [entry]


def test_accept_lock_outside_ci_mode_refuses_at_the_command(monkeypatch, capsys, no_terminal, no_install):
    # Owner answers of 2026-11-03, third set, limit (a), at the operator's command: outside CI mode the exact lock hash
    # shown refuses with exit 2, the screen still shown, and nothing is recorded or installed. Other tests in this
    # worker made run credentials, so the registry is emptied first to reach the CI mode check.
    holds_no_run_credential(monkeypatch)
    shown = supply.screen()
    assert cli.main(["tools", "install", "--accept-lock", shown.lock_sha256]) == 2
    out, err = capsys.readouterr()
    assert shown.text in out
    assert "--accept-lock consents only in CI mode" in err and "GITHUB_EVENT_NAME" in err, err
    assert supply.tools_entries() == []
    nothing_installed()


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


def test_tools_scan_names_each_folder_it_did_not_scan_and_goes_on(monkeypatch, capsys):
    # knight tools scan stopped at the first folder it could not build, nmap's when nmap was not installed. A
    # third-party folder not installed is now skipped with its reason, and the scan goes on (imagescan.scan).
    from knight import imagescan, tools

    monkeypatch.setattr(tools, "folders", lambda root=None: ["nmap", "guard"])
    monkeypatch.setattr(cli.daemons, "lanes", lambda: None)
    record = {"image": "knight-guard:" + "c" * 16, "image_id": "sha256:" + "c" * 64, "grype_version": "0.121.0",
              "db_built": "2026-11-03T04:00:00Z", "findings": []}

    def scan(names, root=None, *, daemon, skipped):
        assert names == ["nmap", "guard"]
        skipped("nmap", "tool_not_installed: build folder nmap at 246e192e9c7e has no row in the manifest")
        return [("guard", record)]

    monkeypatch.setattr(imagescan, "scan", scan)
    assert cli.main(["tools", "scan"]) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[0] == "nmap: not scanned: tool_not_installed: build folder nmap at 246e192e9c7e has no row in the manifest"
    assert out[1].startswith("guard: knight-guard:" + "c" * 16)


def test_tools_scan_says_why_a_scan_was_not_kept(monkeypatch, capsys):
    # A scan held back by images.not_kept wrote nothing, and the command says why. Failed
    # before its fix: the line printed the scan's verdict alone.
    from knight import imagescan, tools

    monkeypatch.setattr(tools, "folders", lambda root=None: ["guard"])
    monkeypatch.setattr(cli.daemons, "lanes", lambda: None)
    why = "this scan was not kept: the record /x.json for sha256:cccccccccccc lists 1 fixable Critical or High finding"
    record = {"image": "knight-guard:" + "c" * 16, "image_id": "sha256:" + "c" * 64, "grype_version": "0.121.0",
              "db_built": "2026-11-01T04:00:00Z", "findings": [], "kept": why}
    monkeypatch.setattr(imagescan, "scan", lambda names, root=None, *, daemon, skipped: [("guard", record)])
    assert cli.main(["tools", "scan"]) == 0
    [line] = capsys.readouterr().out.splitlines()
    assert line.endswith(f": no fixable Critical or High finding; {why}"), line


@pytest.mark.parametrize(("text", "why"), [
    ("[]", "is JSON but not a JSON object"),
    ('{"image_id": "sha256:' + "d" * 64 + '", "image": "knight-box:' + "e" * 16 + '", "findings": "none"}',
     "is not a scan record"),
], ids=["not-an-object", "not-a-record"])
def test_tools_scan_warns_of_a_file_in_the_freshness_folder_it_leaves_out(monkeypatch, capsys, text, why):
    # A file there that is JSON but not an object crashed every scan. The scan
    # now leaves it out of the keep decision and the command names it on stderr, so it is never ignored silently. A JSON
    # object that is not a scan record was left out with no word; it is named too.
    from knight import images, imagescan, tools

    monkeypatch.setattr(tools, "folders", lambda root=None: ["guard"])
    monkeypatch.setattr(cli.daemons, "lanes", lambda: None)
    odd = images.home() / "freshness" / f"{'d' * 64}.json"
    odd.parent.mkdir(parents=True, exist_ok=True)
    odd.write_text(text)
    record = {"image": "knight-guard:" + "c" * 16, "image_id": "sha256:" + "c" * 64, "grype_version": "0.121.0",
              "db_built": "2026-11-03T04:00:00Z", "findings": []}
    monkeypatch.setattr(imagescan, "scan", lambda names, root=None, *, daemon, skipped: [("guard", record)])
    assert cli.main(["tools", "scan"]) == 0
    out, err = capsys.readouterr()
    assert err.splitlines() == [
        f"knight: warning: the file {odd} in the scan record folder {why}, so knight tools scan "
        "leaves it out when it decides whether a scan may be kept; remove it, or scan the image it is named for again "
        "(docs/tool-freshness.md)"]
    assert out.startswith("guard: knight-guard:" + "c" * 16)


@pytest.mark.parametrize("db_built", [None, "2036-01-01T00:00:00Z"], ids=["no-date", "future"])
def test_tools_scan_says_a_record_with_no_database_date_needs_a_rescan(monkeypatch, capsys, db_built):
    # Failed before its fix: the line printed "database of None".
    from knight import imagescan, tools

    monkeypatch.setattr(tools, "folders", lambda root=None: ["guard"])
    monkeypatch.setattr(cli.daemons, "lanes", lambda: None)
    record = {"image": "knight-guard:" + "c" * 16, "image_id": "sha256:" + "c" * 64, "grype_version": "0.121.0",
              "db_built": db_built, "findings": []}
    monkeypatch.setattr(imagescan, "scan", lambda names, root=None, *, daemon, skipped: [("guard", record)])
    assert cli.main(["tools", "scan"]) == 0
    [line] = capsys.readouterr().out.splitlines()
    assert line == (f"guard: knight-guard:{'c' * 16} sha256:cccccccccccc, Grype 0.121.0, database age unknown, needs a rescan: "
                    "no fixable Critical or High finding")


def test_tools_scan_names_a_tool_whose_checkout_lock_moved_under_its_machine_lock_row(monkeypatch, capsys):
    # The machine lock's row wins over the committed tool.lock, so the scan reads the installed
    # lock; it now says when the checkout's lock moved past it, and still scans.
    import json

    from knight import imagescan, tools

    monkeypatch.setattr(tools, "folders", lambda root=None: ["nmap", "guard"])
    monkeypatch.setattr(cli.daemons, "lanes", lambda: None)
    monkeypatch.setattr(imagescan, "scan", lambda names, root=None, *, daemon, skipped: [])
    assert cli.main(["tools", "scan"]) == 0
    assert "moved" not in capsys.readouterr().out
    entry = json.loads((supply._repo(None) / "containers/nmap" / supply.LOCK).read_bytes())
    entry["artifacts"][0]["sha256"] = "e" * 64
    supply.write_machine_lock({"nmap": entry})
    assert cli.main(["tools", "scan"]) == 0
    assert capsys.readouterr().out.splitlines() == ["nmap: the checkout's lock for nmap moved; run knight tools install"]


class Terminal(io.StringIO):
    """Standard output that keeps what has been flushed apart from what waits, and breaks while `broken` is set."""

    def __init__(self):
        super().__init__()
        self.seen, self.broken = "", False

    def write(self, text):
        if self.broken:
            raise BrokenPipeError
        return super().write(text)

    def flush(self):
        self.seen = self.getvalue()


def test_the_install_prints_each_step_at_once_and_a_line_nobody_can_read_stops_nothing(monkeypatch, terminal, no_install):
    """The command said nothing from the yes until every tool was done, 35 minutes on one machine, and looked hung. Each
    step is flushed as it comes, the results still stand at the end, and an output that breaks in between ends no install."""
    screen = Terminal()
    monkeypatch.setattr("sys.stdout", screen)
    answer(monkeypatch, "yes")

    def install(entry, root=None, *, docker, today=None, step=None):
        step("1 of 1: nmap 7.993 begins")
        assert screen.seen.endswith("\n1 of 1: nmap 7.993 begins\n") and "consent recorded in " in screen.seen
        screen.broken = True
        step("1 of 1: nmap 7.993 ends, installed")
        screen.broken = False
        return [INSTALLED]

    monkeypatch.setattr(supply, "install", install)
    assert cli.main(["tools", "install"]) == 0
    after = screen.getvalue().split("1 of 1: nmap 7.993 begins\n")[1]
    assert after.startswith(f"nmap 7.993: installed as knight-nmap:{'a' * 16}, image ") and "the image ids are recorded in" in after


def test_a_pending_tool_fails_the_command(monkeypatch, capsys, terminal, no_install):
    # A tool whose record could not be taken back is pending, not failed: the command prints it as
    # pending with its stage and reason and exits 1, beside a tool that installed.
    pending = {"status": "pending", "not_installable": False, "tool": "naabu", "version": "2.7.0", "stage": "record",
               "reason": "taking the record back failed too"}
    answer(monkeypatch, "yes")
    stand_in_install(monkeypatch, INSTALLED, pending)
    assert cli.main(["tools", "install"]) == 1
    out = capsys.readouterr().out
    assert "naabu 2.7.0: pending, at the record stage: taking the record back failed too" in out
    assert f"nmap 7.993: installed as knight-nmap:{'a' * 16}" in out


def test_no_run_credential_an_earlier_test_made_reaches_this_module():
    # tests/test_credential.py and the run tests leave their credentials in credential._ISSUED
    # for the rest of the worker, and the autouse fixture keeps them out of every test here.
    assert credential.issued_here() == []


def _files_under(folder) -> list[str]:
    return sorted(str(p.relative_to(folder)) for p in folder.rglob("*")) if folder.exists() else []


def test_lock_hash_prints_only_the_lock_hash_the_screen_shows_and_accept_lock_takes(monkeypatch, capsys, no_terminal,
                                                                                     ci_mode, no_install):
    # Owner answers after the classifier stop, item 1 (a): CI reads the hash from this verb, never by parsing the
    # screen of a failed install. It prints the hash alone, writes nothing and fetches nothing.
    from knight import paths

    home = paths.home()
    before = _files_under(home)
    assert cli.main(["tools", "lock-hash"]) == 0
    out, err = capsys.readouterr()
    assert re.fullmatch(r"[0-9a-f]{64}\n", out), out
    assert err == ""
    shown = supply.screen()
    assert out == f"{shown.lock_sha256}\n"
    assert f"Lock hash: {shown.lock_sha256}\n" in shown.text
    assert _files_under(home) == before
    assert supply.tools_entries() == []
    nothing_installed()
    # The hash it printed is the one --accept-lock consents to.
    given = stand_in_install(monkeypatch, INSTALLED)
    assert cli.main(["tools", "install", "--accept-lock", out.strip()]) == 0
    (entry,) = supply.tools_entries()
    assert entry["kind"] == "tool_consent" and entry["data"]["lock_sha256"] == out.strip() and given == [entry]


def test_lock_hash_is_the_screens_own_value_and_never_a_second_computation(monkeypatch, capsys):
    shown = supply.screen()
    monkeypatch.setattr(supply, "screen", lambda root=None: dataclasses.replace(shown, lock_sha256="c" * 64))
    assert cli.main(["tools", "lock-hash"]) == 0
    assert capsys.readouterr().out == "c" * 64 + "\n"


@pytest.mark.parametrize("case", ["not_json", "no_read_permission", "missing", "symbolic_link"])
def test_lock_hash_exits_non_zero_and_prints_no_hash_when_a_lock_cannot_be_read(monkeypatch, capsys, tmp_path, case):
    from knight import gate
    from test_supply_lock import copy_repo

    repo = copy_repo(tmp_path / "repo")
    monkeypatch.setattr(gate, "repo_root", lambda: repo)
    lock = repo / "containers/nmap" / supply.LOCK
    if case == "not_json":
        lock.write_bytes(b"not a lock\n")
    elif case == "no_read_permission":
        if os.geteuid() == 0:
            pytest.skip("root reads a file whatever its mode")
        lock.chmod(0)
    elif case == "missing":
        lock.unlink()
    else:
        (tmp_path / "elsewhere.lock").write_bytes(lock.read_bytes())
        lock.unlink()
        lock.symlink_to(tmp_path / "elsewhere.lock")
    assert cli.main(["tools", "lock-hash"]) == 2
    out, err = capsys.readouterr()
    assert out == ""
    assert err.startswith("refuse: ") and "containers/nmap/tool.lock" in err, err


@pytest.mark.parametrize("error", [supply.ConsentError("no screen"), supply.TrustRootError("no trust table"),
                                   supply.LockError("no lock"), OSError(5, "Input/output error")])
def test_lock_hash_exits_non_zero_on_any_error_reading_the_screen(monkeypatch, capsys, error):
    def broken(root=None):
        raise error

    monkeypatch.setattr(supply, "screen", broken)
    assert cli.main(["tools", "lock-hash"]) == 2
    out, err = capsys.readouterr()
    assert out == "" and err.startswith("refuse: "), err


# --- A tool installed and a settings change as notice events ---------------------------


def logged(kind: str) -> list[dict]:
    """The events of `kind` in the event log of no engagement, each checked against the schema and its kind's row."""
    path = paths.home() / "events" / "knightd.jsonl"
    found = [json.loads(line) for line in path.read_bytes().splitlines()] if path.exists() else []
    for event in found:
        events.validate(event)
    return [event for event in found if event["kind"] == kind]


def test_tools_install_logs_a_tool_installed_notice_after_success_only(monkeypatch, capsys, terminal, no_install):
    """Failed before its change: an install logged no event. Each tool the install reports installed is now logged
    as one `tool_installed` notice, with the tool's name alone, once supply.install has returned; a tool the screen
    named as not installable yet, beside it, logs nothing. The name is held to supply.TOOL, the pattern the lock's
    tool names meet. Failed before its change: the notice was INFORMATIONAL (6), where it should be SIGNIFICANT
    (5)."""
    assert events.TOOL_PATTERN.form.pattern == supply.TOOL.pattern
    answer(monkeypatch, "yes")
    given = stand_in_install(monkeypatch, INSTALLED, NOT_YET)
    real = eventlog.emit
    seen: list[tuple[str, int]] = []

    def emit(kind: str, *args, **kwargs) -> bool:
        seen.append((kind, len(given)))
        return real(kind, *args, **kwargs)

    monkeypatch.setattr(eventlog, "emit", emit)
    assert cli.main(["tools", "install"]) == 0
    assert seen == [("tool_installed", 1)]
    found = logged("tool_installed")
    assert [(e["category"], e["severity"], e["engagement"], e["call_id"], e["data"]) for e in found] == [
        ("notice", events.SIGNIFICANT, None, None, {"tool": "nmap"})]
    raw = (paths.home() / "events" / "knightd.jsonl").read_bytes()
    for word in (b"7.993", b"knight-nmap", b"sha256:", b"zap"):
        assert word not in raw
    # A name outside the pattern is no event at all.
    with pytest.raises(events.EventError):
        events.make("tool_installed", "notice", events.SIGNIFICANT, None, None, {"tool": "Nmap 7"})


def test_a_failed_install_logs_no_tool_installed_event(monkeypatch, capsys, terminal, no_install):
    """A no, a refused consent, and an install whose every tool failed or is pending log no `tool_installed`, a kind
    the event table names."""
    assert events.KINDS["tool_installed"].data == {"tool": events.TOOL_PATTERN}
    answer(monkeypatch, "no")
    assert cli.main(["tools", "install"]) == 1
    failed = {"status": "failed", "not_installable": False, "tool": "naabu", "version": "2.7.0", "stage": "build",
              "reason": "cannot build naabu: no network"}
    pending = {**failed, "status": "pending", "stage": "record", "reason": "taking the record back failed too"}
    answer(monkeypatch, "yes")
    stand_in_install(monkeypatch, failed, pending, NOT_YET)
    assert cli.main(["tools", "install"]) == 1
    monkeypatch.setattr(cli, "_at_a_terminal", lambda: False)
    assert cli.main(["tools", "install"]) == 2
    assert logged("tool_installed") == []


def test_a_settings_change_names_one_of_the_settings_the_chain_records():
    """`settings_changed` is registered, a notice whose `setting` is one of the names a passkey policy record holds
    (passkey.Settings.summary, with the anchor's fields). No path of cli.py records a settings change itself, as
    passkey.record_policy decides whether one is written and says nothing back, so nothing emits it yet.
    Failed before its change: the notice was INFORMATIONAL (6), where it should be SIGNIFICANT (5)."""
    kind = events.KINDS["settings_changed"]
    assert (kind.category, kind.severities) == ("notice", (events.SIGNIFICANT,))
    assert kind.data["setting"].values == tuple(passkey.Settings(anchored=True).summary())
    events.make("settings_changed", "notice", events.SIGNIFICANT, None, None, {"setting": "allow_key_file"})
    with pytest.raises(events.EventError):
        events.make("settings_changed", "notice", events.SIGNIFICANT, None, None, {"setting": "colour"})
