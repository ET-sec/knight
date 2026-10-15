"""Typed profile inputs: the port list and the naabu profile."""

from pathlib import Path

import pytest
import yaml

from knight import profile

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(
    "inputs, message",
    [
        ({"port_profile": "listed"}, "ports must list at least one port for this mode"),
        ({"port_profile": "listed", "ports": []}, "ports must list at least one port for this mode"),
        ({"port_profile": "top100", "ports": [80]}, "ports is only for a mode that scans the ports it lists"),
        ({"port_profile": "listed", "ports": [80, 80]}, "must list each port once"),
        ({"port_profile": "listed", "ports": list(range(1, 1002))}, "at most 1000 of them"),
        ({"port_profile": "listed", "ports": [0]}, "list of port numbers from 1 to 65535"),
        ({"port_profile": "listed", "ports": [65536]}, "list of port numbers from 1 to 65535"),
        ({"port_profile": "listed", "ports": [True]}, "list of port numbers from 1 to 65535"),
        ({"port_profile": "listed", "ports": ["80"]}, "list of port numbers from 1 to 65535"),
        ({"port_profile": "listed", "ports": "80,443"}, "list of port numbers from 1 to 65535"),
    ],
)
def test_a_port_list_is_checked_against_its_mode(inputs, message):
    with pytest.raises(profile.ProfileError, match=message):
        profile.load("scout", "nmap").values(inputs)


def test_a_listed_scan_names_its_ports_in_one_sorted_argument():
    prof = profile.load("scout", "nmap")
    argv = prof.argv({"port_profile": "listed", "ports": [8080, 22, 3000]}, {"resolved_ip": "172.18.0.2", "limits.requests_per_second_per_target": "50"})
    assert argv[argv.index("-p") + 1] == "22,3000,8080" and argv[-1] == "172.18.0.2"
    assert prof.values({"port_profile": "top100"})["ports"] == []


def test_a_port_list_input_needs_a_cap():
    data = yaml.safe_load((ROOT / "profiles" / "scout" / "nmap.yaml").read_text())
    for cap in (None, 0, True, "10"):
        data["inputs"]["ports"] = {"type": "port_list", "default": []} | ({} if cap is None else {"max_items": cap})
        with pytest.raises(profile.ProfileError, match="needs a whole-number max_items of at least 1"):
            profile.validate(data, "scout", "nmap")


def test_the_naabu_profile_is_a_connect_scan_that_never_runs_nmap():
    prof = profile.load("scout", "naabu")
    for argv in prof.data["argv_by_profile"].values():
        assert argv[argv.index("-scan-type") + 1] == "c" and "-Pn" in argv and "-duc" in argv
    assert {"-nmap", "-nmap-cli", "-passive", "-proxy", "-up", "-o"} <= set(prof.data["forbidden_flags"])
    assert prof.data["parser"] == "naabu_json_v1" and prof.tool_class == "recon"
