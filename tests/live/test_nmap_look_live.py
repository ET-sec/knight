"""Every TCP port and nmap's look scripts against the bundled lab, through `knight run`.

Juice Shop listens on port 3000 and no other. A full sweep by each scanner must find that port and only it. The web set
must read the title of n8n's stand-in on port 8080, one script a call names must run there alone, and both pass over the
shop, whose port and answer nmap does not take for a web server's. A set for plant controllers must be refused, since the
lab scope marks no target staging. The scope the test signs raises the rate, so the two sweeps take
seconds; the shop is Knight's own.

Each live test has a counterpart in process in tests/test_all_ports.py and tests/test_nmap_look_scripts.py. Opt in with
KNIGHT_LAB_TESTS=1.
"""

from __future__ import annotations

import os
import shutil
from typing import Any

import pytest

import livelab
import sealed
from knight import lab, run
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
from test_run import home, verified  # noqa: F401 - fixtures

live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running and the lab up",
)

SHOP, PORT = "juice-shop.lab.test", 3000
# A static stand-in of the agents profile (lab/agents/server.py), on a port nmap takes for a web server's.
PAGE, PAGE_PORT, PAGE_TITLE = "n8n.lab.test", 8080, "n8n.io - Workflow Automation"
RATE = 2000


@pytest.fixture
def asked(home):  # noqa: F811
    """Runs one scout call against the shop under a scope of its own, and gives the result and its sealed record."""
    lab.up()
    eng = livelab.engagement("look")
    _, public, scope_doc = livelab.signed(home.parent, eng, targets=[SHOP, PAGE], limits={"requests_per_second_per_target": RATE})

    def ask(tool: str, profile: str | None = None, target: str = SHOP, **inputs: Any) -> tuple[run.Result, dict[str, Any]]:
        call = {"engagement": eng, "run_id": "look", "lane": "scout", "tool": tool, "target": target, "inputs": inputs, **({"profile": profile} if profile else {})}
        result = run.execute(call, scope_doc, public)
        return result, sealed.body(result.record)

    return ask


def said(body: dict[str, Any], port: int) -> dict[str, str]:
    """What each script said on this port, its lines joined."""
    return {r["script"]: "\n".join(r["lines"]) for r in body.get("script_results") or [] if r["port"] == port}


@live
@pytest.mark.parametrize("tool", ["naabu", "nmap"])
def test_a_sweep_of_every_port_finds_the_shops_one_port(asked, tool):
    result, body = asked(tool, port_profile="all")
    assert result.status == "done", (result.reasons, result.detail)
    assert [a["port"] for a in body["assets"] if a["state"] == "open"] == [PORT]
    # The shop refuses at every other port, so each of them answered (naabu's -port-state, nmap's extraports).
    assert body["requests"] == {"asked": 65535, "unanswered": 0}


@live
def test_the_web_set_reads_a_page_and_one_script_a_call_names_runs_alone(asked):
    with livelab.agents_profile():
        result, body = asked("nmap-scripts", "look", target=PAGE, script_set="web", ports=[PAGE_PORT], at_once=50, script_seconds=60, pages=5)
        assert result.status == "done", (result.reasons, result.detail)
        found = said(body, PAGE_PORT)
        assert PAGE_TITLE in found["http-title"] and len([name for name in found if name.startswith("http-")]) > 1, sorted(found)
        assert all(r["address"] == body["call"]["resolved_address"] for r in body["script_results"] if r["place"] in ("port", "host"))
        result, body = asked("nmap-scripts", "chosen", target=PAGE, mode="chosen", scripts=["http-title"], ports=[PAGE_PORT])
        assert result.status == "done", (result.reasons, result.detail)
        # -sV adds the scripts of nmap's version category and nothing else.
        found = said(body, PAGE_PORT)
        assert PAGE_TITLE in found["http-title"] and [name for name in found if name.startswith("http-")] == ["http-title"], sorted(found)


@live
def test_a_web_script_passes_over_a_web_server_nmap_does_not_know(asked):
    # The gap known-gaps.md names. The shop answers on a port nmap does not list for the web, with no Server header, so nmap gives the port
    # no web service and each web script decides that it is not for it. When this fails, the gap is closed and its row goes.
    for profile, inputs in (("look", {"script_set": "web", "at_once": 50, "pages": 5}), ("chosen", {"mode": "chosen", "scripts": ["http-title"]})):
        result, body = asked("nmap-scripts", profile, ports=[PORT], **inputs)
        assert result.status == "done", (result.reasons, result.detail)
        assert not [name for name in said(body, PORT) if name.startswith("http-")], sorted(said(body, PORT))


@live
def test_the_set_for_plant_controllers_is_refused_off_staging(asked):
    result, body = asked("nmap-scripts", "fragile", script_set="industrial", ports=[PORT])
    assert result.status == "refused" and body.get("script_results") is None
    assert any("runs only against staging" in str(r) for r in result.reasons), result.reasons
