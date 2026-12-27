"""--heed-pause: the commands a campaign loop starts hand back the calls they have not started once knight pause holds the
engagement. The dispatcher, the hold and the flag are the real ones; only what a call does is a
stand-in."""

import json
import os

import pytest
from test_campaign_turn import BLOCK, ENGAGEMENT, LIMITS, Children, file_custody, loop_entries, loop_scope, start  # noqa: F401 - fixtures and helpers
from test_decision import home, keys, signed  # noqa: F401 - fixtures
from test_run import docker, verified  # noqa: F401 - fixtures
from test_verifier import OPEN, answer, scanned

from knight import audit, campaign, cli, control, dispatch, run, verifier

CALL = {"engagement": ENGAGEMENT, "run_id": "r1", "lane": "recon", "tool": "nmap", "profile": "tcp-top100", "target": "juice-shop.lab.test"}


def pause():
    control.write_pause(ENGAGEMENT, control.DEFAULT_REASON, "operator", os.getpid())


def run_calls(tmp_path, keys, monkeypatch, does, *more, count=4):  # noqa: F811
    """knight run --calls with one worker, the real dispatcher and `does` in place of run.execute."""
    path, calls = signed(tmp_path, keys), tmp_path / "calls.json"
    calls.write_text(json.dumps([{**CALL, "rank": n + 1} for n in range(count)]))
    made = []

    def execute(call, *args, held=None, **kwargs):
        made.append(call["rank"])
        does(len(made))
        if held is not None and held():
            return run.Result("refused", dict(call), held_back=True)
        return run.Result("done", dict(call))

    monkeypatch.setattr(dispatch.run, "execute", execute)
    code = cli.main(["run", "--scope", str(path), "--pub", str(keys[1]), "--calls", str(calls), "--workers", "1", "--per-target", "1", *more])
    return code, made


def test_a_pause_between_two_calls_hands_the_rest_back(home, tmp_path, keys, monkeypatch, capsys):  # noqa: F811
    # The second call finds the pause as it prepares: it is handed back too, by the lane's own look.
    code, made = run_calls(tmp_path, keys, monkeypatch, lambda n: pause() if n == 2 else None, "--heed-pause")
    out = capsys.readouterr().out
    assert code == campaign.RUN_HELD == 6 and made == [1, 2]
    assert "1 done, 0 refused, 0 failed, 0 halted, 3 held" in out and out.count("not started: knight pause holds this engagement") == 3
    assert "refused as infrastructure" not in out


def test_a_pause_that_stood_before_the_first_call_starts_none(home, tmp_path, keys, monkeypatch):  # noqa: F811
    pause()
    code, made = run_calls(tmp_path, keys, monkeypatch, lambda n: None, "--heed-pause")
    assert (code, made) == (campaign.RUN_HELD, [])


def test_a_run_typed_by_hand_runs_on_and_one_with_nothing_held_ends_as_before(home, tmp_path, keys, monkeypatch):  # noqa: F811
    assert run_calls(tmp_path, keys, monkeypatch, lambda n: None, "--heed-pause") == (campaign.RUN_DONE, [1, 2, 3, 4])
    pause()
    assert run_calls(tmp_path, keys, monkeypatch, lambda n: None) == (campaign.RUN_DONE, [1, 2, 3, 4])


def test_a_refusal_and_a_halt_outrank_the_hold(home, tmp_path, keys, monkeypatch):  # noqa: F811
    path, calls = signed(tmp_path, keys), tmp_path / "calls.json"
    calls.write_text(json.dumps([CALL, CALL]))

    def answers(status):
        def execute_many(calls, verified, public, **kwargs):  # noqa: F811
            kwargs["on_take"](0)
            return dispatch.Results([run.Result(status, dict(CALL), reasons=["x"]), run.Result("refused", dict(CALL), reasons=["not run"])])

        monkeypatch.setattr(dispatch, "execute_many", execute_many)
        return cli.main(["run", "--scope", str(path), "--pub", str(keys[1]), "--calls", str(calls), "--heed-pause"])

    assert [answers(s) for s in ("halted", "refused", "failed", "done")] == [campaign.RUN_HALTED, campaign.RUN_REFUSED, campaign.RUN_HELD, campaign.RUN_HELD]


@pytest.mark.parametrize("argv", [["run", "--call", "x.json"], ["run", "--calls", "x.json", "--dry-run"], ["verify", ENGAGEMENT, "--run-id", "v1", "--dry-run"], ["verify", ENGAGEMENT, "--run-id", "v1", "--ai", "e1"]])
def test_heed_pause_is_refused_where_it_would_mean_nothing(home, tmp_path, keys, capsys, argv):  # noqa: F811
    path = signed(tmp_path, keys)
    assert cli.main([*argv, "--scope", str(path), "--pub", str(keys[1]), "--heed-pause"]) == 2
    assert "--heed-pause goes with" in capsys.readouterr().err


def test_the_loop_gives_both_its_commands_the_flag_and_a_held_run_is_no_failed_step(home, tmp_path, keys, monkeypatch):  # noqa: F811
    file_custody()
    path = signed(tmp_path, keys, campaign={**BLOCK, "verify": True}, limits={**LIMITS, "loop_turns_max": 2})

    class Held(Children):
        """The first run child is held after one call, as the real one is; the second runs everything."""

        def __call__(self, argv, capture, seconds, **more):
            if argv[0] == "run":
                self.run_exit = campaign.RUN_HELD if not self.ran else 0
            if argv[0] == "verify":
                self.started.append(argv)
                return campaign.Child(0, json.dumps({"groups": [], "skipped": []}).encode())
            return super().__call__(argv, capture, seconds, **more)

    children = Held()
    start(path, keys, children)
    runs = [a for a in children.started if a[0] == "run"]
    assert len(runs) == 2 and all("--heed-pause" in a for a in runs)
    ends = [e["data"] for e in loop_entries("loop_turn_end")]
    assert [e.get("held") for e in ends] == [True, None] and "infrastructure" not in ends[0] and "verify" not in ends[0]
    # The held turn started no verify step, not even its dry run; the next one did.
    assert [a[0] for a in children.started].index("verify") > [i for i, a in enumerate(children.started) if a[0] == "run"][1]


def test_a_held_turn_that_made_no_progress_is_not_counted_as_an_idle_one():
    from test_campaign_ledger import Chain

    chain = Chain()
    chain.start()
    for n in (1, 2, 3):
        chain.turn(n)
        chain.end(n, **({"held": True} if n > 1 else {}))
    assert campaign.idle_turns(chain) == 1


def test_a_held_verify_writes_no_verdict_and_says_so(verified, home, docker, monkeypatch, capsys):  # noqa: F811
    found = scanned(verified, docker, monkeypatch)
    answer(docker, monkeypatch, OPEN)
    before = [e["kind"] for e in audit.entries(ENGAGEMENT)]
    pause()
    argv = ["verify", ENGAGEMENT, "--scope", str(verified[3]), "--pub", str(verified[2]), "--run-id", "v1"]
    assert cli.main([*argv, "--heed-pause"]) == campaign.VERIFY_HELD == 6
    out = capsys.readouterr().out
    assert verifier.HELD_NO_VERDICT in out and "inconclusive" not in out.split("\n")[0]
    after = [e["kind"] for e in audit.entries(ENGAGEMENT)][len(before):]
    assert found and not [k for k in after if k.startswith("finding_") or k in ("call", "call_started")], after
    # The same command after the pause judges them, so nothing was lost.
    control.clear_pause(ENGAGEMENT)
    assert cli.main([*argv[:-1], "v2", "--heed-pause"]) in (campaign.VERIFY_DONE, campaign.VERIFY_UNSETTLED)
    assert [e for e in audit.entries(ENGAGEMENT) if e["kind"].startswith("finding_")]


def test_a_stop_the_chain_could_not_record_outranks_the_hold(home, tmp_path, keys, monkeypatch):  # noqa: F811
    # Such a stop is named on the screen alone. Told as a mere pause, the loop would wait for a continue and go on.
    path, calls = signed(tmp_path, keys), tmp_path / "calls.json"
    calls.write_text(json.dumps([CALL, CALL]))

    def execute_many(calls, verified, public, **kwargs):  # noqa: F811
        kwargs["on_take"](0)
        ended = dispatch.Results([run.Result("done", dict(CALL)), run.Result("refused", dict(CALL), reasons=["not run"])])
        ended.unwritten = ("authorization_revoked",)
        return ended

    monkeypatch.setattr(dispatch, "execute_many", execute_many)
    assert cli.main(["run", "--scope", str(path), "--pub", str(keys[1]), "--calls", str(calls), "--heed-pause"]) == campaign.RUN_ERROR


def test_a_held_verify_whose_stop_the_chain_could_not_record_is_unsettled_and_not_held(verified, home, docker, monkeypatch, capsys):  # noqa: F811
    scanned(verified, docker, monkeypatch)
    pause()
    real = dispatch.execute_many

    def execute_many(*args, **kwargs):
        ended = real(*args, **kwargs)
        ended.unwritten = ("authorization_revoked",)
        return ended

    monkeypatch.setattr(dispatch, "execute_many", execute_many)
    argv = ["verify", ENGAGEMENT, "--scope", str(verified[3]), "--pub", str(verified[2]), "--run-id", "v1", "--heed-pause"]
    assert cli.main(argv) == campaign.VERIFY_UNSETTLED and verifier.HELD_NO_VERDICT in capsys.readouterr().out
