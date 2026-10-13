import json
import os
import shutil
import threading
import time
from pathlib import Path

import pytest

from knight import audit, cli, dispatch, run, scope

ROOT = Path(__file__).resolve().parents[1]
live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running",
)


def call(target, n=0):
    return {"engagement": "lab-001", "run_id": f"r{n}", "lane": "scout", "tool": "nmap", "target": target}


class Tracker:
    """Stands in for run.execute and records how many calls overlap."""

    def __init__(self, seconds=0.05):
        self.seconds = seconds
        self.lock = threading.Lock()
        self.now = 0
        self.peak = 0
        self.by_target = {}
        self.peak_by_target = {}

    def __call__(self, c, *args, **kwargs):
        t = c["target"]
        with self.lock:
            self.now += 1
            self.by_target[t] = self.by_target.get(t, 0) + 1
            self.peak = max(self.peak, self.now)
            self.peak_by_target[t] = max(self.peak_by_target.get(t, 0), self.by_target[t])
        time.sleep(self.seconds)
        with self.lock:
            self.now -= 1
            self.by_target[t] -= 1
        return run.Result("done", dict(c))


@pytest.fixture
def tracker(monkeypatch):
    t = Tracker()
    monkeypatch.setattr(run, "execute", t)
    return t


def test_workers_run_calls_at_the_same_time(tracker):
    calls = [call(f"h{i}.lab.test", i) for i in range(8)]
    results = dispatch.execute_many(calls, {}, Path("x"), workers=4)
    assert tracker.peak == 4
    assert [r.call["run_id"] for r in results] == [c["run_id"] for c in calls]  # order kept


def test_one_target_never_gets_more_than_its_limit(tracker):
    calls = [call("juice-shop.lab.test", i) for i in range(8)]
    dispatch.execute_many(calls, {}, Path("x"), workers=8, per_target=2)
    assert tracker.peak_by_target["juice-shop.lab.test"] == 2


def test_target_limit_ignores_case_and_trailing_dot(tracker):
    calls = [call("Juice-Shop.lab.test.", 0), call("juice-shop.lab.test", 1), call("JUICE-SHOP.LAB.TEST", 2)]
    dispatch.execute_many(calls, {}, Path("x"), workers=3, per_target=1)
    assert max(tracker.peak_by_target.values()) == 1


def test_one_failing_call_does_not_stop_the_batch(monkeypatch):
    def flaky(c, *a, **k):
        if c["run_id"] == "r1":
            raise run.RunError("bad call")
        return run.Result("done", dict(c))

    monkeypatch.setattr(run, "execute", flaky)
    results = dispatch.execute_many([call("a.lab.test", 0), call("b.lab.test", 1), call("c.lab.test", 2)], {}, Path("x"))
    assert [r.status for r in results] == ["done", "refused", "done"]
    assert "bad call" in results[1].reasons[0]


def test_embedded_approvals_are_passed_for_verification(monkeypatch):
    seen = []
    monkeypatch.setattr(run, "execute", lambda c, s, k, **kw: seen.append(kw["approval_doc"]) or run.Result("done", c))
    dispatch.execute_many([dict(call("a.lab.test"), approval={"nonce": "n"}), dict(call("b.lab.test"), approval="junk")], {}, Path("x"))
    assert {"nonce": "n"} in seen and None in seen


@pytest.mark.parametrize(("workers", "per_target"), [(0, 1), (33, 1), (4, 0), (2, 3)])
def test_bad_limits_are_refused(workers, per_target):
    with pytest.raises(run.RunError):
        dispatch.execute_many([], {}, Path("x"), workers=workers, per_target=per_target)


# --- command line ------------------------------------------------------------


@pytest.fixture
def signed(tmp_path):
    lab = tmp_path / "lab.yaml"
    shutil.copy(ROOT / "examples" / "scope" / "lab.yaml", lab)
    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    scope.sign(lab, private)
    return lab, public


def test_cli_batch_from_json_lines(tracker, signed, tmp_path, capsys):
    path = tmp_path / "calls.jsonl"
    path.write_text("\n".join(json.dumps(call(f"h{i}.lab.test", i)) for i in range(3)) + "\n")
    assert cli.main(["run", "--scope", str(signed[0]), "--pub", str(signed[1]), "--calls", str(path), "--workers", "3"]) == 0
    assert "3 done, 0 refused, 0 failed, 0 halted" in capsys.readouterr().out


@pytest.mark.parametrize(("status", "code"), [("refused", 2), ("failed", 1), ("halted", 3)])
def test_cli_batch_exit_codes(monkeypatch, signed, tmp_path, status, code):
    monkeypatch.setattr(run, "execute", lambda c, *a, **k: run.Result(status, c))
    path = tmp_path / "calls.json"
    path.write_text(json.dumps([call("a.lab.test")]))
    assert cli.main(["run", "--scope", str(signed[0]), "--pub", str(signed[1]), "--calls", str(path)]) == code


def test_cli_batch_rejects_mixed_flags_and_empty_files(signed, tmp_path, capsys):
    path = tmp_path / "calls.json"
    path.write_text("[]")
    base = ["run", "--scope", str(signed[0]), "--pub", str(signed[1])]
    assert cli.main([*base, "--calls", str(path)]) == 2
    assert cli.main([*base, "--calls", str(path), "--dry-run"]) == 2
    assert cli.main(base) == 2
    assert "--call for one call" in capsys.readouterr().err


# --- the real thing ------------------------------------------------------------


@live
def test_real_batch_against_the_lab(signed, tmp_path, monkeypatch):
    from knight import lab

    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    lab.up()
    verified = scope.verify(*signed)
    calls = [dict(call("juice-shop.lab.test", i), inputs={"port_profile": "top100"}) for i in range(3)]
    calls.append(call("keycloak.lab.test", 9))
    started = time.monotonic()
    results = dispatch.execute_many(calls, verified, signed[1], workers=4, per_target=3)
    assert [r.status for r in results] == ["done", "done", "done", "refused"]
    assert all(r.assets and r.assets[0]["port"] == 3000 for r in results[:3])
    assert audit.verify(audit.chain_path("lab-001")) == 5
    assert audit.read("lab-001")[0]["kind"] == "credential_issue"
    print(f"batch of 4 took {time.monotonic() - started:.1f}s")
