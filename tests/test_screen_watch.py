"""knight campaign watch (src/knight/cli.py `_campaign_watch`): the live run screen as a person starts it, over a real
chain in a private Knight home."""

import json
import socket
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_decision import home, keys, signed  # noqa: F401 - fixtures, and the helper that signs a lab scope

from knight import audit, cli, decision, output, scope

ENG = "lab-001"
ESCAPES = "\x1b[2J\x1b]0;owned\x07\r\nHALTED: forged"
CAMPAIGN = {"campaign": {"goal": {"kind": "rules_exhausted"}, "verify": False},
            "limits": {"loop_turns_max": 5, "loop_calls_max": 50, "loop_tool_seconds_max": 7200, "loop_requests_max": 1000}}


def started(target="juice-shop"):
    return audit.append(ENG, "call_started", {"run_id": "r1", "lane": "scout", "tool": "nmap", "target": target, "deadline": "2027-01-01T00:00:00Z"})


def ran(capsys, *more, code=0):
    """Run knight campaign watch through cli.main and give its standard output and standard error."""
    assert cli.main(["campaign", "watch", ENG, *more]) == code
    out = capsys.readouterr()
    return out.out, out.err


def watched(monkeypatch, capsys, steps, *more):
    """Run the watch with a sleep that takes one step of `steps` each time and ends the watch as Ctrl+C does after the last."""
    real, slept = cli._campaign_watch, []

    def sleep(seconds):
        slept.append(seconds)
        if len(slept) > len(steps):
            raise KeyboardInterrupt
        steps[len(slept) - 1]()

    with monkeypatch.context() as m:
        m.setattr(cli, "_campaign_watch", lambda args: real(args, sleep=sleep))
        code = cli.main(["campaign", "watch", ENG, *more])
    out = capsys.readouterr()
    return code, out.out, out.err, slept


def tree(folder):
    return {p.relative_to(folder).as_posix(): p.read_bytes() if p.is_file() else None for p in sorted(Path(folder).rglob("*"))}


def test_watch_draws_the_chain_again_until_ctrl_c(home, monkeypatch, capsys):  # noqa: F811
    code, out, err, slept = watched(monkeypatch, capsys, [started], "--every", "7")
    views = out.split("\n\n")
    assert (code, err, slept) == (0, "", [7, 7]) and len(views) == 2
    assert "no audit chain" in views[0] and "of which 1 may still run" in views[1] and "juice-shop" in views[1]


def test_on_a_terminal_each_view_starts_on_a_cleared_screen(home, monkeypatch, capsys):  # noqa: F811
    monkeypatch.setattr("sys.stdout.isatty", lambda: True, raising=False)
    started(ESCAPES)
    _, out, _, _ = watched(monkeypatch, capsys, [lambda: None])
    assert out.startswith(cli.CLEAR_SCREEN) and out.count("\x1b") == 2 * cli.CLEAR_SCREEN.count("\x1b")


def test_the_window_is_the_terminals_own_and_is_asked_at_every_view(home, monkeypatch, capsys):  # noqa: F811
    for n in range(20):
        started(f"h{n}")
    monkeypatch.setattr(audit, "halted", lambda engagement: True)
    monkeypatch.setattr("sys.stdout.isatty", lambda: True, raising=False)
    monkeypatch.setattr("sys.stdout.fileno", lambda: 1, raising=False)
    monkeypatch.setenv("COLUMNS", "300")
    monkeypatch.setenv("LINES", "300")
    sizes = iter([(80, 24), (60, 9), (0, 0)])
    monkeypatch.setattr(cli.os, "get_terminal_size", lambda fd: next(sizes))
    code, out, _, _ = watched(monkeypatch, capsys, [lambda: None, lambda: None])
    views = [v.splitlines() for v in out.split(cli.CLEAR_SCREEN)[1:]]
    assert code == 0 and [len(v) <= most for v, most in zip(views, (23, 8, 23), strict=True)] == [True] * 3 and len(views[0]) > 8
    assert all(v[0].startswith("HALTED: ") and max(map(len, v)) <= wide for v, wide in zip(views, (80, 60, 80), strict=True))


def test_a_target_name_holding_terminal_escapes_prints_inert_through_the_command(home, capsys):  # noqa: F811
    started(ESCAPES)
    out, _ = ran(capsys, "--once")
    assert not output.UNSAFE.search(out.replace("\n", "")) and "\\x1b[2J\\x1b]0;owned" in out
    assert not [line for line in out.splitlines() if line.startswith("HALTED")]
    as_json, _ = ran(capsys, "--once", "--json")
    assert as_json.isascii() and as_json.count("\n") == 1 and json.loads(as_json)["calls"][0]["target"] == ESCAPES


def test_watch_prints_the_halt_command_says_what_pause_holds_and_runs_neither(home, monkeypatch, capsys):  # noqa: F811
    audit.append(ENG, "loop_started", {"loop": "L1", "rule_sets": ["web-1"], "scope_sha256": "ab" * 32})
    before = tree(home)
    for owner, name in ((subprocess, "Popen"), (subprocess, "run"), (socket.socket, "connect"), (audit, "append"), (audit, "halt")):
        monkeypatch.setattr(owner, name, lambda *a, _n=name, **k: pytest.fail(f"the screen called {_n}"))
    out, _ = ran(capsys, "--once")
    assert f"stop everything now: knight halt {ENG} --reason WHY" in out
    assert f"hold the loop: knight pause {ENG}, until knight continue {ENG}; end it: Ctrl+C in the terminal knight campaign start runs in" in out
    assert tree(home) == before


def test_the_campaign_loop_heeds_the_pause_flag_so_the_screens_words_hold():
    # The words above are true for as long as the loop looks at knightd's flag before its steps and its children between
    # their calls (tests/test_campaign_pause.py and tests/test_campaign_heed.py). A change that takes either away fails here too.
    source = Path(cli.__file__).parent
    loop = (source / "campaign.py").read_text(encoding="utf-8")
    assert loop.count("self.hold()") >= 2 and loop.count('"--heed-pause"') == 2 and "campaign.flagged" in (source / "cli.py").read_text(encoding="utf-8")
    assert "hold the loop: knight pause" in (source / "screen.py").read_text(encoding="utf-8")


def test_a_planted_run_record_changes_nothing_in_the_view(home, capsys):  # noqa: F811
    started()
    before, _ = ran(capsys, "--once", "--json")
    for folder in ("runs", f"engagements/{ENG}.noindex/runs"):
        (home / folder).mkdir(parents=True, exist_ok=True)
        (home / folder / "99999999T000000-nmap-done.json").write_text('{"call": {"target": "planted"}, "status": "done"}', encoding="utf-8")
    after, _ = ran(capsys, "--once", "--json")
    assert {**json.loads(after), "age_seconds": 0, "calls": 0} == {**json.loads(before), "age_seconds": 0, "calls": 0} and "planted" not in after


def test_the_view_is_built_from_audit_entries_and_never_from_audit_read(home, monkeypatch, capsys):  # noqa: F811
    started()
    monkeypatch.setattr(audit, "read", lambda *a, **k: pytest.fail("audit.read is unverified"))
    out, _ = ran(capsys, "--once")
    assert "of which 1 may still run" in out


def test_a_broken_chain_ends_the_watch_and_draws_nothing_from_it(home, monkeypatch, capsys):  # noqa: F811
    started()

    def forge():
        path = audit.chain_path(ENG)
        path.write_text(path.read_text(encoding="utf-8").replace("juice-shop", "other-shop"), encoding="utf-8")

    code, out, err, slept = watched(monkeypatch, capsys, [forge, lambda: None])
    assert (code, len(slept)) == (2, 1) and "other-shop" not in out and out.count("chain entry") == 1
    assert err.startswith("refuse: ") and err.count("\n") == 1


def test_a_view_that_takes_longer_than_the_interval_is_followed_by_as_long_a_wait(home, monkeypatch, capsys):  # noqa: F811
    started()
    now = iter([0.0, 5.5, 100.0, 100.5])
    monkeypatch.setattr(cli, "time", SimpleNamespace(monotonic=lambda: next(now)))  # cli's name alone: the chain's lock reads the real clock
    code, out, _, slept = watched(monkeypatch, capsys, [lambda: None])
    slow, quick = out.split("\n\n")
    assert (code, slept) == (0, [5.5, 2])
    assert "a view of this chain takes 6 seconds, so the next one waits as long" in slow and "a view of this chain" not in quick


def test_a_lock_held_too_long_is_said_and_the_next_view_is_drawn(home, monkeypatch, capsys):  # noqa: F811
    started()
    real, tries = audit.entries, []

    def entries(engagement):
        tries.append(engagement)
        if len(tries) == 1:
            raise audit.LockTimeout("the chain's lock is held\x1b[2J")
        return real(engagement)

    monkeypatch.setattr(audit, "entries", entries)
    code, out, err, _ = watched(monkeypatch, capsys, [lambda: None])
    assert (code, err) == (0, "") and out.startswith("refuse: the chain's lock is held\\x1b[2J\n") and "of which 1 may still run" in out


def test_the_signed_limits_stand_beside_what_the_loop_spent(home, tmp_path, keys, capsys):  # noqa: F811
    path = signed(tmp_path, keys, **CAMPAIGN)
    sha256 = decision.scope_sha256(scope.verify(path, keys[1], read_only=True))
    audit.append(ENG, "loop_started", {"loop": "L1", "rule_sets": ["web-1"], "scope_sha256": sha256})
    out, _ = ran(capsys, "--once", "--scope", str(path), "--pub", str(keys[1]))
    assert "turns 0 of 5, calls 0 of 50, tool seconds 0 of 7200, requests 0 of 1000" in out
    plain, _ = ran(capsys, "--once")
    assert "give --scope and --pub" in plain and "turns 0, calls 0" in plain


@pytest.mark.parametrize("wrong", ["no key", "a file that is no key", "another engagement", "an unsigned scope", "no safe id"])
def test_what_cannot_be_checked_is_refused_before_the_first_view(home, tmp_path, keys, capsys, wrong):  # noqa: F811
    path = signed(tmp_path, keys, **CAMPAIGN)
    junk = tmp_path / "junk.pub"
    junk.write_text("no key\n", encoding="utf-8")
    loose = tmp_path / "loose.yaml"
    loose.write_bytes(Path(path).read_bytes())
    argv, said = {
        "no key": ([ENG, "--scope", str(path)], "--scope needs --pub"),
        "a file that is no key": ([ENG, "--pub", str(junk)], ""),
        "another engagement": (["lab-002", "--scope", str(path), "--pub", str(keys[1])], "is for engagement 'lab-001', not 'lab-002'"),
        "an unsigned scope": ([ENG, "--scope", str(loose), "--pub", str(keys[1])], ""),
        "no safe id": (["../x"], "cannot name a file"),
    }[wrong]
    assert cli.main(["campaign", "watch", *argv, "--once"]) == 2
    out = capsys.readouterr()
    assert out.out == "" and out.err.startswith("refuse: ") and said in out.err
    assert cli.main(["campaign", "watch", *argv, "--once", "--streamer"]) == 2
    out = capsys.readouterr()
    assert out.out == "" and out.err == f"refuse: {cli.SCREEN_REFUSAL}\n"


def test_a_shared_screen_names_no_engagement_and_no_target(home, capsys):  # noqa: F811
    started("client-a.example")
    for more in ((), ("--json",)):
        out, err = ran(capsys, "--once", "--streamer", *more)
        assert ENG not in out and "client" not in out and "target 1" in out and cli._alias(ENG) in out and err == ""


def test_a_halt_stands_on_the_screen(home, monkeypatch, capsys):  # noqa: F811
    started()
    monkeypatch.setattr(audit, "halted", lambda engagement: engagement == ENG)
    out, _ = ran(capsys, "--once")
    assert out.splitlines()[0] == "HALTED: no new call starts until knight resume"


@pytest.mark.parametrize("more", [["--every", "0"], ["--every", "3601"], ["--every", "1.5"], ["--once", "--every", "3"]])
def test_an_interval_out_of_bounds_or_beside_once_is_refused(more, capsys):
    with pytest.raises(SystemExit) as stop:
        cli.build_parser().parse_args(["campaign", "watch", ENG, *more])
    assert stop.value.code == 2
    assert cli.build_parser().parse_args(["campaign", "watch", ENG]).every == cli.WATCH_SECONDS


def test_status_and_the_screen_share_one_redraw_loop(home, monkeypatch, capsys):  # noqa: F811
    # The loop knight status --watch had for itself: a reader that has gone ends either watch quietly with exit 0.
    def gone(*args, **kwargs):
        raise BrokenPipeError

    monkeypatch.setattr(cli, "_quiet_stdout", lambda: None)
    monkeypatch.setattr("builtins.print", gone)
    for argv in (["status", "--watch"], ["campaign", "watch", ENG]):
        assert cli.main(argv) == 0


def test_the_page_and_the_limits_name_what_the_command_does_not_say():
    root = Path(__file__).resolve().parents[1]
    page = (root / "docs" / "events.md").read_text(encoding="utf-8").split("## knight campaign watch\n", 1)[1].split("\n## ", 1)[0]
    for said in ("schema `knight.screen/1`", "A chain that does not verify ends it with exit 2.", "a halt is its first line", "that flag holds `knightd`'s queue and a campaign loop, and not a `knight run` typed by hand"):
        assert said in page, said
    row = next(line for line in (root / "docs/engineering/known-gaps.md").read_text(encoding="utf-8").splitlines() if line.startswith("| The live run screen says"))
    for said in ("its screen still says `running by the chain`", "`knight status` shows them and this screen does not", "planned and not built"):
        assert said in row, said
