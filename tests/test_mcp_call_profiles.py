"""The mcp-call profiles: the no-token call profile and the call_token profile, each with its file.

Failed before: mcp-call was proposed with no profiles, and no profile file existed. The
token profile stayed in planned_profiles until M5-key-route brought its key route; K4
gives it its file and takes it off the list.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

from knight import profile, tools

ROOT = Path(__file__).resolve().parents[1]
PROFILES = ROOT / "profiles" / "mcp"
SURFACES = re.compile(r"joust|navigator|activity|dry.?run|log", re.IGNORECASE)


def _files() -> list[Path]:
    return sorted(PROFILES.glob("mcp-call.*.yaml"))


def test_the_call_profile_loads_with_exploit_class_and_single_port_and_no_profile_is_planned():
    entry = tools.catalog()["mcp-call"]
    assert entry["status"] == "current" and entry["class"] == "exploit" and entry["origin"] == "in_house"
    assert entry["never_auto"] == ["data_change"] and entry["code"] == "mcp-call/"
    assert entry["profiles"] == {"call": "exploit", "call_token": "exploit"}
    assert "planned_profiles" not in entry
    assert sorted(entry["single_port"]) == ["call", "call_token"]
    assert "endpoint_bound" not in entry and "grandfathered" not in entry
    # call_token presents a token, so it carries credential_use under profile_never_auto.
    assert entry["profile_never_auto"] == {"call_token": ["credential_use"]}
    assert [p.name for p in _files()] == ["mcp-call.call.yaml", "mcp-call.call_token.yaml"]
    loaded = profile.load("mcp", "mcp-call", catalog_profile="call")
    data = loaded.data
    assert (data["id"], data["tool"], data["lane"], data["catalog_profile"], data["class"]) == (
        "mcp-call.call", "mcp-call", "mcp", "call", "exploit")
    assert data["build"] == "mcp-call" and data["binary"] == "/opt/knight/mcp_call.py"
    assert data["egress_port"] == "port" and data["inputs"]["port"] == {"type": "port"}
    assert data["parser"] == "mcp_call_v1" and data["capabilities"] == []
    assert "credential_delivery" not in data
    # The harness runs both profiles; an unknown profile name has no file, so knight run refuses it.
    assert sorted(p.data["catalog_profile"] for p in tools.runnable("mcp-call", entry)) == ["call", "call_token"]
    with pytest.raises(profile.ProfileError):
        profile.load("mcp", "mcp-call", catalog_profile="call_token_rotate")
    # The argv takes the address, path, scheme and rate from the harness alone, and the page and size as typed inputs.
    [argv] = data["argv_by_profile"].values()
    assert argv == ["mcp-call", "--scheme", "{mcp.scheme}", "--server-name", "{mcp.server_name}", "--host", "{resolved_ip}", "--port", "{inputs.port}",
                    "--path", "{mcp.path}", "--rate", "{limits.requests_per_second_per_target}", "--tool",
                    "{inputs.tool}", "--page", "{inputs.page}", "--page-size", "{inputs.page_size}"]


def test_no_mcp_call_profile_names_an_attack_list_and_none_takes_a_finding_input_or_text():
    for path in _files():
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert "attack" not in data and data["atlas"], path.name
        kinds = {spec["type"] for spec in data["inputs"].values()}
        assert kinds <= {"enum", "port", "int", "mcp_server_ref"}, path.name
        for name, spec in data["inputs"].items():
            if spec["type"] == "int":
                assert spec["min"] >= 1 and spec["max"] <= 10000, name
            if spec["type"] == "enum":
                assert all(re.fullmatch(r"[a-z_]+", v) for v in spec["values"]), name
        loaded = profile.load("mcp", "mcp-call", catalog_profile=data["catalog_profile"])
        assert loaded.attack == () and loaded.atlas == tuple(data["atlas"])


def test_no_mcp_call_profile_input_reads_a_dry_run_joust_navigator_or_log_surface():
    for path in _files():
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        for name, spec in data["inputs"].items():
            assert not SURFACES.search(name), name
            assert not SURFACES.search(" ".join(str(v) for v in spec.get("values", []))), name
        for template in data["argv_by_profile"].values():
            for arg in template:
                for slot in re.findall(r"\{([^}]+)\}", arg):
                    assert slot.split(".")[0] in {"inputs", "mcp", "resolved_ip", "limits"}, slot
                    assert not SURFACES.search(slot), slot


def test_the_tool_enum_holds_only_list_invoices():
    for path in _files():
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert data["inputs"]["tool"] == {"type": "enum", "values": ["list_invoices"], "default": "list_invoices"}
        assert data["inputs"]["page"] == {"type": "int", "min": 1, "max": 10000, "default": 1}
        assert data["inputs"]["page_size"] == {"type": "int", "min": 1, "max": 50, "default": 50}
    # The image holds the same closed set and ranges, and refuses any other value itself.
    client = (ROOT / "containers/mcp-call" / "mcp_call.py").read_text()
    assert 'TOOLS = ("list_invoices",)' in client
    assert "MAX_PAGE = 10000" in client and "MAX_PAGE_SIZE = 50" in client


def test_the_call_token_profile_names_stdin_delivery_reads_key_once_no_capability_and_the_declared_audience_slot():
    # Failed before: call_token was under planned_profiles and had no file.
    entry = tools.catalog()["mcp-call"]
    assert "planned_profiles" not in entry and entry["profiles"]["call_token"] == "exploit"
    loaded = profile.load("mcp", "mcp-call", catalog_profile="call_token")
    data = loaded.data
    assert (data["id"], data["catalog_profile"], data["class"]) == ("mcp-call.call_token", "call_token", "exploit")
    assert data["credential_delivery"] == "stdin" and loaded.credential_delivery == "stdin"
    assert data["reads_key_once"] is True and data["capabilities"] == []
    assert not {"broker", "output", "env", "environment", "key_file"} & data.keys()
    assert data["parser"] == "mcp_call_v1" and data["egress_port"] == "port" and data["timeout_seconds"] == 180
    assert data["estimate"]["requests_at_least"] == {"call_token": 4} and data["cleanup"].strip()
    assert set(data["forbidden_flags"]) >= {"--token", "--command", "--args", "--env"}
    # The declared audience is the foreign_server input, an mcp_server_ref with no default, in one argument slot.
    assert data["inputs"]["foreign_server"] == {"type": "mcp_server_ref"}
    [argv] = data["argv_by_profile"].values()
    assert argv[-2:] == ["--declared-audience", "{inputs.foreign_server}"]
    assert argv.count("{inputs.foreign_server}") == 1 and "--token" not in argv
    # The client takes the flag the slot fills, and no flag of the profile is one the image refuses.
    client = (ROOT / "containers/mcp-call" / "mcp_call.py").read_text()
    assert 'AUDIENCE_FLAG = "--declared-audience"' in client
