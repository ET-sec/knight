"""Typed profile inputs: the port list and the naabu profile."""

import dataclasses
from pathlib import Path

import pytest
import yaml

from knight import parsers, profile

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


def test_a_profile_naming_an_unregistered_parser_fails_validate():
    # A misspelled parser passed load and failed only once the tool had run (parse.parse); the registry now refuses it here.
    data = yaml.safe_load((ROOT / "profiles" / "scout" / "nmap.yaml").read_text())
    for bad in ("nmap_xlm_v1", "rdap_json_v1", ["nmap_xml_v1"]):
        with pytest.raises(profile.ProfileError, match="is not a registered tool parser"):
            profile.validate(dict(data, parser=bad), "scout", "nmap")
    del data["parser"]
    profile.validate(data, "scout", "nmap")


def test_a_tool_profile_naming_an_osint_kind_parser_fails_validate(monkeypatch):
    planted = dataclasses.replace(parsers.REGISTRY["nmap_xml_v1"], name="osint_planted_v1", kind="osint")
    monkeypatch.setitem(parsers.REGISTRY, "osint_planted_v1", planted)
    data = yaml.safe_load((ROOT / "profiles" / "scout" / "nmap.yaml").read_text())
    with pytest.raises(profile.ProfileError, match="is not a registered tool parser"):
        profile.validate(dict(data, parser="osint_planted_v1"), "scout", "nmap")


@pytest.mark.parametrize("arg", ["--output", "-hc", "--health-check", "-ss=true", "-iv", "--ip-version=6", "-stream", "-ping", "-verify", "-dns-order"])
def test_a_naabu_flag_that_leaves_the_connect_scan_is_refused_in_any_spelling(arg):
    data = yaml.safe_load((ROOT / "profiles" / "scout" / "naabu.yaml").read_text())
    data["argv_by_profile"]["top100"] = data["argv_by_profile"]["top100"] + [arg]
    with pytest.raises(profile.ProfileError, match="is a forbidden flag"):
        profile.validate(data, "scout", "naabu")


def test_a_value_that_spells_a_flag_name_is_not_a_flag():
    data = yaml.safe_load((ROOT / "profiles" / "scout" / "naabu.yaml").read_text())
    data["forbidden_flags"] = data["forbidden_flags"] + ["c"]
    profile.validate(data, "scout", "naabu")  # -scan-type c: "c" is the value, not a flag


def test_a_port_list_floor_must_be_the_list_its_mode_scans():
    data = yaml.safe_load((ROOT / "profiles" / "scout" / "nmap.yaml").read_text())
    data["estimate"]["requests_at_least"]["top100"] = "ports"
    with pytest.raises(profile.ProfileError, match="or a port_list input, for each mode"):
        profile.validate(data, "scout", "nmap")


def test_a_list_scanning_mode_counts_its_list_never_a_fixed_number():
    data = yaml.safe_load((ROOT / "profiles" / "scout" / "nmap.yaml").read_text())
    data["estimate"]["requests_at_least"]["listed"] = 1
    with pytest.raises(profile.ProfileError, match="or a port_list input, for each mode"):
        profile.validate(data, "scout", "nmap")


@pytest.mark.parametrize("entry", ["--", "-", "---"])
def test_a_forbidden_flag_of_only_dashes_is_refused(entry):
    data = yaml.safe_load((ROOT / "profiles" / "scout" / "nmap.yaml").read_text())
    data["forbidden_flags"] = data["forbidden_flags"] + [entry]
    with pytest.raises(profile.ProfileError, match="not only dashes"):
        profile.validate(data, "scout", "nmap")


@pytest.mark.parametrize("arg", ["-p", "--port", "-tp", "-ep", "-exclude-ports"])
def test_naabu_never_takes_another_port_list(arg):
    data = yaml.safe_load((ROOT / "profiles" / "scout" / "naabu.yaml").read_text())
    data["argv_by_profile"]["top100"] = data["argv_by_profile"]["top100"] + [arg, "-"]
    with pytest.raises(profile.ProfileError, match="is a forbidden flag"):
        profile.validate(data, "scout", "naabu")


def test_a_profile_can_pass_its_own_timeout_to_its_tool():
    # The crawler stops a margin before this timeout, so Knight never has to kill it (crawler/crawl.py).
    from knight import profile as p

    prof = p.load("web", "scrapling", catalog_profile="fetch")
    argv = prof.argv({"scheme": "http", "port": 3000}, {"target": "a.lab.test", "limits.requests_per_second_per_target": "5"})
    assert argv[argv.index("--timeout") + 1] == str(prof.timeout_seconds) == "900"
    assert "timeout_seconds" in p.KNOWN_SLOTS


# --- The port an osint call is judged on ----------------------------------------
# The test below failed before its fix.


def test_profile_egress_fields_gives_an_osint_call_its_port(tmp_path):
    # An osint source has no profile with a port input; its port is the catalog's egress_port, which the gate
    # reads too, so every caller that asks the gate about a lookup hands it the port the guard opens.
    for tool in ("crtsh", "rdap", "mail_posture"):
        assert profile.egress_fields("osint", tool, None, {}) == {"egress_port": 443}
    assert profile.egress_fields("osint", "no_such_source", None, {}) == {}
    # A catalog with no port for a source gives the call none, and the gate refuses it.
    root = tmp_path / "root"
    (root / "catalog").mkdir(parents=True)
    doc = yaml.safe_load((ROOT / "catalog" / "tools.yaml").read_text())
    doc["catalog"]["tools"]["crtsh"]["osint"].pop("egress_port", None)
    (root / "catalog" / "tools.yaml").write_text(yaml.safe_dump(doc))
    assert profile.egress_fields("osint", "crtsh", None, {}, root=root) == {}
