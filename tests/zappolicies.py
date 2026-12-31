"""The scan policies of ZAP's attack rules with the weak page each rule must find, and the run that shows it.

tests/live/zap_policy_target.py serves one weak page for each rule and a sound twin beside it, on the loopback of a
container with no network, and runs active.py under the policy. Three live modules share this file, so that no one lab
job carries them all: tests/live/test_zap_policies_live.py runs the quick policies, tests/live/test_zap_policies_waits_live.py
the two whose rules wait fifteen seconds a request, and tests/live/test_zap_policies_sound_live.py the same site with none
of its holes.

Two rules prepare another's work and raise nothing of their own: 40016 stores the marker that 40014 looks for, and 40017
finds the page it came back on. One rule has nothing to work on here: 10058 sends a posted form again as a GET, and this
scan posts no form. Two more have nothing to work on: 40044 replaces a body that is XML or YAML, and no scan sends one, and
20015 looks for a TLS fault, and the practice site speaks none. And one cannot work anywhere: 90039 asks MongoDB to sleep 15 and holds the answer against 15 seconds,
while MongoDB counts that number in thousandths of a second, so its weak page, which counts as MongoDB does, stays unseen.
The day a new release of ZAP mends that, the waits test fails and says so.
"""

from __future__ import annotations

import json
from pathlib import Path

import livelab

from knight import daemons, images

ROOT = Path(__file__).resolve().parents[1]

# Each policy's rules with the page each must name.
WEAK = {
    "lab-1": {"40018": "/weak/40018"},
    "look-paths": {"0": "/files/", "41": "/files/list.php", "42": "/files/list.php", "10045": "/WEB-INF/classes/app/Practice.class",
                   "10095": "/files/list.php.bak", "20016": "/crossdomain.xml", "40028": "/elmah.axd", "40029": "/trace.axd",
                   "40032": "/.htaccess", "40034": "/.env", "40035": "/server-status", "40042": "/actuator/health"},
    "look-replies": {"10051": "/list.html", "10104": "/replies", "20012": "/token", "40025": "/replies", "40040": "/replies", "90027": "/"},
    "files": {"6": "/weak/6", "43": "/show.php", "20017": "/run.php"},
    "xss": {"40012": "/weak/40012", "40014": "/shown"},
    "code": {rule: f"/weak/{rule}" for rule in ("40009", "90017", "90019", "90020", "90025", "90035", "90037")},
    "query": {"40033": "/weak/40033", "90021": "/weak/90021"},
    "known-holes": {"10048": "/weak/10048", "20018": "/run.php", "40045": "/spring", "40048": "/"},
    "requests": {"20014": "/form", "20019": "/weak/20019", "40003": "/weak/40003", "40008": "/weak/40008", "40038": "/%2e/closed",
                 "90024": "/weak/90024", "90034": "/latest/meta-data/"},
    "sql-time": {rule: f"/weak/{rule}" for rule in ("40019", "40020", "40021", "40022", "40027")},
    "crash": {rule: f"/weak/{rule}" for rule in ("30001", "30002", "30003")},
    "remote-file": {"7": "/weak/7"},
    "methods": {"90028": "/dav"},
}
QUIET = {"40016", "40017", "10058", "90039", "40044", "20015"}  # the rules that raise nothing here, each for the reason above
# What each policy may send besides GET. The spider and the site's own links are GETs.
METHODS = {"look-replies": {"TRACE", "OPTIONS"}, "known-holes": {"POST"}, "methods": {"OPTIONS", "PROPFIND"}}
WAITS = ("code", "sql-time")  # the policies whose rules wait fifteen seconds a request
# The policies whose sound twin is the same site with no hole in it.
# Each with the alerts it raises there all the same, which is none but one: a try of 40038 asks for the home page with an
# X-Original-URL header and takes the home page's own answer for a way round the refused page.
BARE = {"look-paths": {}, "look-replies": {}, "files": {}, "xss": {}, "known-holes": {}, "requests": {"40038": ["/"]},
        "crash": {}, "remote-file": {}, "methods": {}}


def scan(policy: str, *extra: str) -> dict:
    tag = images.ensure("zap-active", daemon=daemons.lanes())
    ran = livelab.docker(
        "run", "--rm", "--network", "none", "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=512m", "--user", "65534:65534",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--security-opt", f"seccomp={ROOT / 'sandbox/seccomp' / 'zap-active.json'}",
        "--memory", "2g", "--pids-limit", "512", "--cpus", "2",
        "-v", f"{ROOT / 'tests' / 'live'}:/probe:ro", "--entrypoint", "/usr/bin/python3", tag, "-B", "/probe/zap_policy_target.py", policy, *extra,
        timeout=1200,
    )
    assert ran.returncode == 0, ran.stderr[-2000:]
    said = json.loads(ran.stdout.strip().splitlines()[-1])
    assert said["rc"] == 0 and said["summary"]["scan_stopped_at_limit"] is False, ran.stderr[-2000:]
    # Every rule ran to its end and every request got an answer, so the wrapper can say how many there were.
    assert said["summary"]["requests"]["asked"] > 0 and said["summary"]["requests"]["unanswered"] == 0, said["summary"]
    assert set(said["methods"]) <= {"GET", "HEAD"} | METHODS.get(policy, set()), said["methods"]
    return said


def finds_its_weak_pages_alone(policy: str) -> None:
    """Every rule of `policy` raises an alert on its own weak page, and no rule on a sound one."""
    said = scan(policy)
    raised = said["raised"]
    missed = {rule: page for rule, page in WEAK[policy].items() if page not in raised.get(rule, [])}
    assert not missed, (missed, raised)
    assert set(raised) == set(WEAK[policy]) == set(said["summary"]["rules"]) - QUIET, raised
    assert not [page for pages in raised.values() for page in pages if page.startswith("/sound/")], raised
