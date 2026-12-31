"""The settings a call may give the two port scanners: ports left out, how hard nmap asks, how often a silent port is
tried again and how long each waits.

Each is an input with the tool's own default, so a call that names none runs the command it always ran. Failed before the
inputs came: a call that named one was refused as naming an unknown input.
"""

from pathlib import Path

import pytest
import yaml

from knight import advisor, counting, profile

ROOT = Path(__file__).resolve().parents[1]
SLOTS = {"resolved_ip": "192.0.2.10", "limits.requests_per_second_per_target": "50"}
NMAP = {
    "exclude_ports": ([9100, 502], ["--exclude-ports", "502,9100"]),
    "version_intensity": ("9", ["--version-intensity", "9"]),
    "timing": ("0", ["-T", "0"]),
    "retries": ("0", ["--max-retries", "0"]),
    "first_wait": ("2s", ["--initial-rtt-timeout", "2s"]),
    "least_wait": ("100ms", ["--min-rtt-timeout", "100ms"]),
    "most_wait": ("30s", ["--max-rtt-timeout", "30s"]),
}
NAABU = {
    "exclude_ports": ([9100, 502], ["-exclude-ports", "502,9100"]),
    "retries": ("10", ["-retries", "10"]),
    "wait_ms": ("5000", ["-timeout", "5000"]),
    "pause_seconds": ("30", ["-warm-up-time", "30"]),
}
EVERY = [("nmap", name) for name in NMAP] + [("naabu", name) for name in NAABU]


def scanner(tool):
    return profile.load("scout", tool)


@pytest.mark.parametrize("tool, name", EVERY)
def test_a_setting_adds_its_own_words_and_no_other(tool, name):
    value, words = {"nmap": NMAP, "naabu": NAABU}[tool][name]
    for mode in ("top100", "all"):
        plain = scanner(tool).argv({"port_profile": mode}, SLOTS)
        assert scanner(tool).argv({"port_profile": mode, name: value}, SLOTS) == [*plain, *words]


def test_every_setting_at_once_and_beside_a_listed_scan():
    for tool, settings in (("nmap", NMAP), ("naabu", NAABU)):
        inputs = {name: value for name, (value, _) in settings.items()}
        argv = scanner(tool).argv({"port_profile": "listed", "ports": [22, 80], **inputs}, SLOTS)
        assert argv[argv.index("-p") + 1] == "22,80"
        assert all(words[0] in argv and argv[argv.index(words[0]) + 1] == words[1] for _, words in settings.values())


@pytest.mark.parametrize("tool, name, bad", [
    ("nmap", "exclude_ports", ["22"]), ("nmap", "exclude_ports", [0]), ("nmap", "exclude_ports", "22"), ("nmap", "exclude_ports", [22, 22]),
    ("naabu", "exclude_ports", ["/etc/hosts"]), ("nmap", "version_intensity", "10"), ("nmap", "version_intensity", 9), ("nmap", "timing", "5"),
    ("nmap", "retries", "11"), ("nmap", "first_wait", "1h"), ("nmap", "most_wait", "2s --script vuln"), ("naabu", "retries", "11"), ("naabu", "retries", "0"),
    ("naabu", "wait_ms", "5s"), ("naabu", "wait_ms", 5000), ("naabu", "pause_seconds", "-1"), ("nmap", "exclude_ports", []),
])
def test_a_value_out_of_its_kind_is_refused(tool, name, bad):
    with pytest.raises(profile.ProfileError):
        scanner(tool).argv({"port_profile": "top100", name: bad}, SLOTS)


def test_the_preset_that_drops_a_slow_hosts_results_is_not_offered():
    # nmap's -T5 gives up on a host after 15 minutes and prints none of what it found there, which reads as nothing open.
    assert scanner("nmap").data["inputs"]["timing"]["values"] == ["0", "1", "2", "3", "4"]


@pytest.mark.parametrize("tool, seconds", [("nmap", 1800 + 14418), ("naabu", 900 + 3933)])
def test_a_sweep_that_names_no_minutes_keeps_the_time_the_harness_reckons(tool, seconds):
    # A setting a call may name must not lengthen the slot of every sweep that names none.
    assert scanner(tool).time_limit({"port_profile": "all"}, 50) == seconds == scanner(tool).time_limit({"port_profile": "all", "minutes": 0}, 50)


@pytest.mark.parametrize("tool", ["nmap", "naabu"])
def test_a_call_may_name_its_own_minutes_for_a_slow_setting(tool):
    # nmap's preset 0 waits minutes between two tries, so no reckoning from the rate gives it the time it needs.
    for mode in ("top100", "all"):
        for minutes in (1, 600, 10080):
            assert scanner(tool).time_limit({"port_profile": mode, "minutes": minutes}, 50) == minutes * 60
        assert scanner(tool).argv({"port_profile": mode, "minutes": 600}, SLOTS) == scanner(tool).argv({"port_profile": mode}, SLOTS)
    for bad in (-1, 10081, "60", True):
        with pytest.raises(profile.ProfileError):
            scanner(tool).time_limit({"port_profile": "all", "minutes": bad}, 50)


def test_minutes_beside_reckoned_attempts_default_to_the_reckoned_time():
    inputs = _data()["inputs"]
    for bad in ({"default": 5}, {"min": 1, "default": 1}):
        with pytest.raises(profile.ProfileError, match="time_input"):
            profile.validate(_data(inputs={**inputs, "minutes": {**inputs["minutes"], **bad}}), "scout", "nmap")


def test_an_exploit_class_profile_takes_no_minutes_of_the_calls_own():
    # The minutes stand on no command line, so an approval's args_sha256 does not hold them: a signed call could run longer
    # than its signer read.
    for file, tool in (("naabu", "naabu"), ("nmap-scripts.look", "nmap-scripts")):
        data = yaml.safe_load((ROOT / "profiles" / "scout" / f"{file}.yaml").read_text(encoding="utf-8"))
        signed = {**data, "class": "exploit", "seccomp": "nuclei"}
        # Without the key the same profile loads, so nothing but the key stands in its way.
        profile.validate({k: v for k, v in signed.items() if k != "time_input"}, "scout", tool)
        with pytest.raises(profile.ProfileError, match="time_input is for a profile no approval binds"):
            profile.validate(signed, "scout", tool)


def test_neither_does_a_capture_class_profile_nor_one_that_takes_a_finding():
    # A signature binds a capture class call too, and a replay of exploit work whatever class its own profile has.
    # Failed before: the refusal said "a profile no approval binds" and asked for the exploit class alone.
    look = yaml.safe_load((ROOT / "profiles" / "scout" / "naabu.yaml").read_text(encoding="utf-8")) | {"class": "capture"}
    replay = yaml.safe_load((ROOT / "profiles" / "web" / "replay.request.yaml").read_text(encoding="utf-8"))
    assert replay["class"] == "verify"
    replay |= {"time_input": "minutes", "inputs": {**replay["inputs"], "minutes": {"type": "int", "min": 1, "max": 10, "default": 2}}}
    for data, lane, tool in ((look, "scout", "naabu"), (replay, "web", "replay")):
        profile.validate({k: v for k, v in data.items() if k != "time_input"}, lane, tool)
        with pytest.raises(profile.ProfileError, match="time_input is for a profile no approval binds"):
            profile.validate(data, lane, tool)


def test_a_left_out_port_list_never_reads_as_the_ports_to_scan():
    with pytest.raises(profile.ProfileError, match="ports must list at least one port"):
        scanner("nmap").argv({"port_profile": "listed", "exclude_ports": [22]}, SLOTS)
    assert "exclude_ports" not in scanner("nmap").values({"port_profile": "top100"})


def _data(**change):
    return {**yaml.safe_load((ROOT / "profiles" / "scout" / "nmap.yaml").read_text(encoding="utf-8")), **change}


def test_a_port_list_an_entry_adds_is_passed_by_that_entry_alone():
    profile.validate(_data(), "scout", "nmap")
    when = _data()["argv_when_set"]
    # Its entry must pass it, or a call's list would change nothing and be in no hash.
    with pytest.raises(profile.ProfileError, match="argv_when_set exclude_ports"):
        profile.validate(_data(argv_when_set={**when, "exclude_ports": ["--exclude-ports", "22"]}), "scout", "nmap")
    # And no template may pass it too, or a scan of the listed ports would leave the same ports out.
    argv = _data()["argv_by_profile"]
    with pytest.raises(profile.ProfileError, match="argv_when_set exclude_ports"):
        profile.validate(_data(argv_by_profile={**argv, "top100": [*argv["top100"], "-p", "{inputs.exclude_ports}"]}), "scout", "nmap")


def test_the_advisor_is_offered_no_setting():
    # How hard to scan a client's host is a person's choice.
    for tool, settings in (("nmap", NMAP), ("naabu", NAABU)):
        [offered] = [m["inputs"] for m in advisor.menu() if m["tool"] == tool]
        assert not set(offered) & {*settings, "minutes"}, tool


def folded(closed):
    """nmap's output for a host that refused `closed` ports, which nmap folds into one count."""
    return (f'<?xml version="1.0"?><nmaprun><host><address addr="192.0.2.10" addrtype="ipv4"/><ports><extraports state="closed" count="{closed}">'
            f'<extrareasons reason="conn-refused" count="{closed}"/></extraports></ports></host></nmaprun>').encode()


@pytest.mark.parametrize("named, asked", [
    ({"port_profile": "all", "exclude_ports": [9100, 502]}, 65533),
    ({"port_profile": "listed", "ports": [22, 80, 443], "exclude_ports": [22]}, 2),
    # One left out that was never listed takes nothing off.
    ({"port_profile": "listed", "ports": [22, 80, 443], "exclude_ports": [9100]}, 3),
    # nmap takes the next port of its table for each one left out, so its short lists stay as long (services.cc gettoppts).
    ({"port_profile": "top100", "exclude_ports": [22]}, 100),
    ({"port_profile": "top1000", "exclude_ports": [22, 80]}, 1000),
])
def test_a_scan_that_leaves_ports_out_is_held_to_the_ports_it_was_asked_for(named, asked):
    # Failed before: nmap said of fewer ports than the whole list holds, so its count was thrown away and the scan read as inconclusive.
    prof = scanner("nmap")
    values = prof.values(named)
    assert counting.counted("nmap_xml_v1", folded(asked), prof, values)["requests"] == {"asked": asked, "unanswered": 0}
    # One port short of that is still no sound count.
    assert counting.counted("nmap_xml_v1", folded(asked - 1), prof, values)["requests"] is None
