"""Every TCP port: the `all` mode of both port scanners, naabu's `listed` mode and its slices, and a time limit that
follows the signed rate.

A port neither scanner tries is a service nothing in Knight ever tests, and before this mode a call reached 1,000 of
65,535. A full sweep at the default rate takes longer than either tool's own time limit, so the limit grows with what
the mode sends: a sweep the signed scope slows down is given the time it then needs.
"""

import json
from pathlib import Path

import pytest
import yaml

from knight import admission, estimate, parse, profile, run
from test_run import SCAN, _routed_as, home, verified  # noqa: F401  (home and verified are fixtures)

ROOT = Path(__file__).resolve().parents[1]
SLOTS = {"resolved_ip": "192.0.2.10", "limits.requests_per_second_per_target": "50"}
PORTS = 65535


def scanner(tool):
    return profile.load("scout", tool)


def words(tool, **inputs):
    return scanner(tool).argv(inputs, SLOTS)


def test_nmap_all_asks_for_every_tcp_port_and_nothing_else_changes():
    everything, some = words("nmap", port_profile="all"), words("nmap", port_profile="top1000")
    assert "-p-" in everything and "--top-ports" not in everything
    assert [w for w in some if w not in ("--top-ports", "1000")] == [w for w in everything if w != "-p-"]


def test_naabu_all_asks_for_every_tcp_port_and_nothing_else_changes():
    everything, some = words("naabu", port_profile="all"), words("naabu", port_profile="top1000")
    assert everything[everything.index("-top-ports") + 1] == "full"
    assert [("1000" if w == "full" else w) for w in everything] == some


def test_naabu_listed_tries_exactly_the_ports_a_call_names():
    argv = words("naabu", port_profile="listed", ports=[9000, 22])
    assert argv[argv.index("-p") + 1] == "22,9000" and "-top-ports" not in argv
    with pytest.raises(profile.ProfileError, match="at least one port"):
        words("naabu", port_profile="listed")
    # The most a call names still fits in one argument of the command line (128 KiB on Linux).
    most = scanner("naabu").data["inputs"]["ports"]["max_items"]
    assert most >= 20000 and len(",".join(str(p) for p in range(PORTS - most + 1, PORTS + 1))) < 128 * 1024


def test_a_full_sweep_can_be_cut_in_slices_and_a_call_without_one_keeps_its_command():
    argv = words("naabu", port_profile="all", slice="2/4")
    assert argv == [*words("naabu", port_profile="all"), "-shard", "2/4"]
    for total in (2, 4, 8):
        assert {f"{n}/{total}" for n in range(1, total + 1)} <= set(scanner("naabu").data["inputs"]["slice"]["values"])
    with pytest.raises(profile.ProfileError, match="is not one of"):
        words("naabu", port_profile="all", slice="5/4")


@pytest.mark.parametrize("tool", ["nmap", "naabu"])
def test_the_calls_of_before_keep_their_command_and_their_time(tool):
    prof = scanner(tool)
    for mode in ("top100", "top1000"):
        assert prof.time_limit({"port_profile": mode}, 50) == prof.timeout_seconds == {"nmap": 1800, "naabu": 900}[tool]
        assert mode.removeprefix("top") in prof.argv({"port_profile": mode}, SLOTS)


@pytest.mark.parametrize("tool, passes", [("nmap", 1), ("naabu", 3)])
@pytest.mark.parametrize("rate", [1, 10, 50, 10000])
def test_the_time_limit_of_a_full_sweep_fits_the_sweep_at_any_signed_rate(tool, passes, rate):
    prof = scanner(tool)
    assert prof.time_limit({"port_profile": "all"}, rate) >= PORTS * passes / rate + prof.timeout_seconds


def _changed(tool="naabu", **change):
    data = yaml.safe_load((ROOT / "profiles" / "scout" / f"{tool}.yaml").read_text())
    return {**data, **change}


@pytest.mark.parametrize("bad", [None, [], {}, {"nowhere": 5}, {"all": 0}, {"all": "9"}, {"all": True}, {"all": 1.5}, {"all": 10**12}],
                         ids=["none", "list", "empty", "no_such_mode", "zero", "text", "bool", "fraction", "past_the_bound"])
def test_a_profile_whose_attempts_are_no_whole_number_of_a_mode_is_refused(bad):
    profile.validate(_changed(), "scout", "naabu")
    with pytest.raises(profile.ProfileError, match="attempts_at_most"):
        profile.validate(_changed(attempts_at_most=bad), "scout", "naabu")


def test_a_profile_whose_attempts_are_fewer_than_its_estimate_says_it_sends_is_refused():
    with pytest.raises(profile.ProfileError, match="attempts_at_most"):
        profile.validate(_changed(attempts_at_most={"all": PORTS - 1}), "scout", "naabu")


def test_the_estimate_counts_every_port_and_gives_the_sweep_its_time():
    for tool in ("nmap", "naabu"):
        inputs = {"port_profile": "all"}
        prof = scanner(tool)
        job = estimate._job({"rank": 1, "key": "k", "target": "t", "inputs": inputs}, prof, prof.values(inputs), 50)
        assert (job["requests"], job["requests_bound"], job["seconds"]) == (PORTS, "at_least", (PORTS - 1) // 50)
        assert job["capped_by_timeout"] is False and job["timeout_seconds"] == prof.time_limit(inputs, 50)


def test_the_queue_counts_a_full_sweep_at_its_own_time():
    call = {"lane": "scout", "tool": "naabu", "inputs": {"port_profile": "all"}}
    seen = {}
    assert admission.call_cost(call, seen) == scanner("naabu").time_limit(call["inputs"], profile.DEFAULT_RATE)
    # One profile's modes differ, so a sweep read first never lends its time to the next call.
    assert admission.call_cost({**call, "inputs": {"port_profile": "top100"}}, seen) == 900
    # A call whose inputs the profile refuses costs what a call of an unread profile does, and raises nothing.
    assert admission.call_cost({**call, "inputs": {"port_profile": "nowhere"}}, seen) == profile.DEFAULT_TIMEOUT_SECONDS
    assert admission.call_cost({**call, "inputs": 7}, seen) == profile.DEFAULT_TIMEOUT_SECONDS


def test_the_queue_reads_a_profile_that_does_not_load_once(monkeypatch):
    asked, seen = [], {}
    monkeypatch.setattr(profile, "load", lambda *a, **k: asked.append(a) or (_ for _ in ()).throw(profile.ProfileError("no")))
    call = {"lane": "scout", "tool": "naabu", "inputs": {"port_profile": "all"}}
    assert [admission.call_cost(call, seen) for _ in range(3)] == [profile.DEFAULT_TIMEOUT_SECONDS] * 3
    assert len(asked) == 1


def test_the_run_loop_gives_a_full_sweep_its_time(verified, home, monkeypatch):  # noqa: F811
    fake = _routed_as(monkeypatch, "assets")
    result = run.execute(dict(SCAN, inputs={"port_profile": "all"}), verified[0], verified[2])
    assert result.status == "done", result.reasons
    rate = (verified[0].get("limits") or {}).get("requests_per_second_per_target", profile.DEFAULT_RATE)
    assert [r.timeout for r in fake.tools] == [scanner("nmap").time_limit({"port_profile": "all"}, rate)] and "-p-" in result.argv


def test_a_host_that_answers_on_every_port_fits_naabus_output():
    line = json.dumps({"host": "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", "ip": "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", "timestamp": "2026-12-29T13:32:44.964510619Z",
                       "port": 65535, "protocol": "tcp", "tls": False}) + "\n"
    [cap] = scanner("naabu").output_manifest.values()
    assert len(line) * PORTS <= cap <= parse.MAX_INPUT
    every = "".join(json.dumps({"ip": "192.0.2.10", "port": n, "protocol": "tcp"}) + "\n" for n in range(1, PORTS + 1))
    assert len(parse.parse("naabu_json_v1", every.encode())) == PORTS
