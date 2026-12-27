"""The lab's bot check page (lab/botcheck/server.py) and its answer key (lab/answers/botcheck.yaml).

The page is the stand-in the disguised crawl's live test (tests/live/test_stealth_live.py) runs against: a client that
names itself or runs no script never reads the human title. These run the server's own handler on loopback with no
Docker and hold the key to the server and the compose service. Each failed before 6b: there was no lab/botcheck.
"""

from __future__ import annotations

import http.client
import importlib.util
import json
import threading
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType

import pytest
import yaml

from knight import lab

ROOT = Path(__file__).resolve().parents[1]
KEY = yaml.safe_load((ROOT / "lab" / "answers" / "botcheck.yaml").read_text(encoding="utf-8"))
BROWSER = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.7339.80 Safari/537.36",
           "Accept-Language": "en-US,en;q=0.9"}


def _server() -> ModuleType:
    """lab/botcheck/server.py, loaded from its file: it is the lab image's program, not part of Knight."""
    spec = importlib.util.spec_from_file_location("knight_lab_botcheck", ROOT / "lab" / "botcheck" / "server.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


S = _server()


@pytest.fixture
def served() -> Iterator[int]:
    httpd = S.ThreadingHTTPServer(("127.0.0.1", 0), S.Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield httpd.server_address[1]
    finally:
        httpd.shutdown()
        httpd.server_close()


def get(port: int, path: str, headers: dict[str, str], method: str = "GET") -> tuple[int, str, dict[str, str]]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.request(method, path, headers=headers)
        reply = conn.getresponse()
        return reply.status, reply.read().decode(), {k.lower(): v for k, v in reply.getheaders()}
    finally:
        conn.close()


def title(body: str) -> str | None:
    return body.split("<title>", 1)[1].split("</title>", 1)[0] if "<title>" in body else None


def test_the_key_names_the_servers_own_values_and_the_compose_service():
    assert KEY["version"] == 1 and KEY["scheme"] == "http" and KEY["port"] == S.PORT
    assert tuple(KEY["pages"]) == S.PAGES and KEY["cases"] == S.CASES
    assert KEY["titles"] == {"unchecked": S.UNCHECKED, "refused": S.REFUSED, "human": S.HUMAN, "bot": S.BOT}
    assert tuple(KEY["server_signs"]) == S.SERVER_SIGNS and tuple(KEY["client_signs"]) == S.CLIENT_SIGNS
    assert {(v["tool"], v["profile"]): v["human"] for v in KEY["verdicts"]} == {
        ("scrapling", "fetch"): False, ("playwright", "browse"): False, ("stealth", "crawl"): True}
    doc = yaml.safe_load(lab.compose_file().read_text(encoding="utf-8"))
    service, lure = doc["services"]["botcheck"], doc["services"]["lure"]
    assert service["profiles"] == ["botcheck"] and service["networks"] == {"lab": {"aliases": [KEY["host"]]}}
    assert "ports" not in service and "expose" not in service
    for key in ("read_only", "cap_drop", "security_opt"):
        assert service[key] == lure[key], key
    assert (service["build"], service["image"], service["pull_policy"]) == ("botcheck", "knight-lab-botcheck:local", "build")
    dockerfile = (lab.compose_file().parent / "botcheck" / "Dockerfile").read_text(encoding="utf-8")
    assert "USER 65534:65534" in dockerfile and "@sha256:" in dockerfile


def test_a_browser_that_shows_no_server_sign_gets_the_page_with_its_script_and_no_cookie(served):
    for path in S.PAGES:
        status, body, headers = get(served, path, BROWSER)
        assert (status, title(body)) == (200, S.UNCHECKED)
        assert "navigator.webdriver" in body and "/verdict?" in body and json.dumps(S.HUMAN) in body
        assert "set-cookie" not in headers


@pytest.mark.parametrize("change, sign", [
    ({"User-Agent": "python-httpx/0.28.1"}, "not_a_browser"),
    ({"User-Agent": BROWSER["User-Agent"].replace("Chrome/", "HeadlessChrome/")}, "headless_agent"),
    ({"Sec-CH-UA": '"HeadlessChrome";v="140"'}, "headless_hint"),
    ({"Accept-Language": ""}, "no_language"),
])
def test_each_server_sign_refuses_the_page(served, change, sign):
    status, body, _ = get(served, "/", {**BROWSER, **change})
    assert (status, title(body)) == (403, S.REFUSED)
    assert sign in S.server_signs({**BROWSER, **change})


def test_the_verdict_is_a_get_the_relay_lets_through_and_is_logged_with_its_client_signs(served, capsys):
    # The handler logs only a visitor from another address, so the log line is read from answer itself.
    status, _, line = S.answer("GET", "/verdict?page=%2Flogin&signs=webdriver%2Cheadless_agent", BROWSER)
    assert status == 204 and line["page"] == "/login" and line["client_signs"] == ["webdriver", "headless_agent"]
    assert S.answer("GET", "/verdict?page=%2F&signs=", BROWSER)[2]["client_signs"] == []
    assert get(served, "/verdict?page=%2F&signs=", BROWSER)[0] == 204
    # Loopback is the healthcheck: nothing is printed for it.
    assert capsys.readouterr().out == ""
    assert get(served, "/other", BROWSER)[0] == 404 and get(served, "/", BROWSER, "POST")[0] == 405
    # A long query is cut, so a visitor cannot fill the log.
    assert len(S.answer("GET", "/verdict?page=" + "a" * 5000, BROWSER)[2]["page"]) == S.MAX_FIELD


def test_each_line_names_the_time_path_signs_and_status():
    assert S.stamp(S.datetime(2026, 12, 22, 12, 0, tzinfo=S.UTC)) == "2026-12-22T12:00:00.000000Z"
    status, _, line = S.answer("GET", "/", {"User-Agent": "curl/8"})
    # Each line also says whether the request carried a cookie (reach 1): this one carried none.
    assert status == 403 and line == {"method": "GET", "path": "/", "server_signs": ["not_a_browser", "no_language"], "cookie": False}


# --- The browser cases of the live test reach knight-net as the gate allows ---------------------
# Failed before the fix: the cases asked daemons.lanes().on_knight_net, and lanes() refuses a knight-net socket, so they
# skipped or errored everywhere; the old unit test hid it with a lanes() that returned knight-net.


def test_the_live_browser_cases_take_knight_net_by_the_gates_path_and_never_ask_lanes_for_it():
    import ast

    path = ROOT / "tests" / "live" / "test_stealth_live.py"
    text = path.read_text(encoding="utf-8")
    tree = ast.parse(text)
    assert "on_knight_net" not in text and "off_knight_net" not in text
    assert any(isinstance(n, ast.ImportFrom) and n.module == "test_m3b_exit" and any(a.name == "knight_net" for a in n.names)
               for n in tree.body)
    fixtures = {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}
    world = fixtures["world"]
    assert "knight_net" in [a.arg for a in world.args.args]
    assert 'web_daemon="knight-net"' in ast.get_source_segment(text, world)
    for case in ("test_a_headless_browse_is_refused_by_the_server", "test_the_disguised_crawl_reads_human_behind_its_relay_at_its_share"):
        assert [a.arg for a in fixtures[case].args.args] == ["world"], case
    assert [a.arg for a in fixtures["test_a_plain_fetch_reads_no_human_page"].args.args] == ["lanes_world"]


# --- The bot check page on knight-net ----------------------


def test_the_knight_net_export_carries_the_bot_check_image_built_on_the_lanes_daemon(monkeypatch):
    from knight import images

    monkeypatch.setenv(images.NET_LAB_SWITCH, "1")  # Under the lab tests' switch alone
    listed = images.net_images()
    assert ("lab", "botcheck") in listed and images.lab_ref("botcheck") == lab.BOTCHECK_IMAGE == service_image()
    assert lab.BOTCHECK_IMAGE in images.net_refs().values()


def service_image() -> str:
    return yaml.safe_load(lab.compose_file().read_text(encoding="utf-8"))["services"]["botcheck"]["image"]


def test_the_page_starts_on_knight_net_with_plain_docker_words_and_nothing_built_or_pulled():
    words = lab.botcheck_run()
    assert words[:4] == ["run", "--detach", "--pull", "never"] and words[-1] == lab.BOTCHECK_IMAGE
    assert "--read-only" in words and words[words.index("--network-alias") + 1] == KEY["host"]
    assert words[words.index("--network") + 1] == lab.NETWORK and "compose" not in words and "build" not in words
    assert words[words.index("--cap-drop") + 1] == "ALL"


def test_the_live_world_on_knight_net_starts_the_page_without_compose():
    text = (ROOT / "tests" / "live" / "test_stealth_live.py").read_text(encoding="utf-8")
    world = text.split("def world(", 1)[1].split("\ndef ", 1)[0]
    assert "botcheck_net(net)" in world and "_compose" not in world
    assert "lab.up_botcheck_net(daemon)" in text and "lab.down_botcheck_net(daemon)" in text


# --- The page's healthcheck runs with docker exec, never as --health-cmd ----------


def test_the_page_starts_with_no_health_cmd_and_is_probed_in_exec_form():
    words = lab.botcheck_run()
    assert not [w for w in words if w.startswith("--health")], words
    health = lab.botcheck_health()
    service = yaml.safe_load(lab.compose_file().read_text(encoding="utf-8"))["services"]["botcheck"]["healthcheck"]
    assert list(health.probe) == service["test"][1:] and health.retries == service["retries"]
    live = (ROOT / "tests" / "live" / "test_stealth_live.py").read_text(encoding="utf-8")
    net = live.split("def botcheck_net(", 1)[1].split("\ndef ", 1)[0]
    assert net.index("try:") < net.index("lab.up_botcheck_net(daemon)")


# --- up_botcheck_net by what it does, with a stand-in docker ----------------


class StandInDocker:
    """lab._docker as a script: `run` exits `start`; each `exec` probe exits the next of `probes` (then the last one);
    every command is kept, and the clock moves one interval per probe."""

    def __init__(self, start=0, probes=(0,)):
        self.start, self.probes, self.calls, self.now = start, list(probes), [], 0.0

    def __call__(self, daemon, env, *args, timeout=None):
        import subprocess

        self.calls.append(args)
        if args[0] == "run":
            return subprocess.CompletedProcess(args, self.start, "", "no such image" if self.start else "")
        if args[0] == "exec":
            code = self.probes.pop(0) if len(self.probes) > 1 else self.probes[0]
            return subprocess.CompletedProcess(args, code, "", "")
        return subprocess.CompletedProcess(args, 0, "", "")

    def sleep(self, seconds):
        self.now += seconds


def _up(monkeypatch, fake):
    from knight import daemons

    monkeypatch.setattr(lab, "_docker", fake)
    monkeypatch.setattr(lab.time, "sleep", fake.sleep)
    monkeypatch.setattr(lab.time, "monotonic", lambda: fake.now)
    return daemons.Daemon("knight-net", "unix:///knight-test/net.sock")


def test_a_page_healthy_at_once_is_up_and_kept(monkeypatch):
    fake = StandInDocker(probes=[0])
    lab.up_botcheck_net(_up(monkeypatch, fake))
    assert [c[0] for c in fake.calls] == ["run", "exec"]
    assert fake.calls[1][1:] == (lab.BOTCHECK_CONTAINER, *lab.botcheck_health().probe)


def test_a_page_healthy_after_two_failures_is_up(monkeypatch):
    fake = StandInDocker(probes=[1, 1, 0])
    lab.up_botcheck_net(_up(monkeypatch, fake))
    assert [c[0] for c in fake.calls] == ["run", "exec", "exec", "exec"] and "rm" not in [c[0] for c in fake.calls]


def test_a_page_never_healthy_is_removed_and_refused(monkeypatch):
    fake = StandInDocker(probes=[1])
    with pytest.raises(lab.LabError, match="did not become healthy"):
        lab.up_botcheck_net(_up(monkeypatch, fake))
    assert fake.calls[-1] == ("rm", "--force", lab.BOTCHECK_CONTAINER)


def test_a_page_whose_start_failed_is_removed_and_refused(monkeypatch):
    fake = StandInDocker(start=125)
    with pytest.raises(lab.LabError, match="did not start"):
        lab.up_botcheck_net(_up(monkeypatch, fake))
    assert [c[0] for c in fake.calls] == ["run", "rm"]


def test_with_no_lab_switch_the_export_carries_no_lab_image(monkeypatch):
    from knight import images

    monkeypatch.delenv(images.NET_LAB_SWITCH, raising=False)
    assert not [name for kind, name in images.net_images() if kind == "lab"]
    monkeypatch.setenv(images.NET_LAB_SWITCH, "0")
    assert not [name for kind, name in images.net_images() if kind == "lab"]
    monkeypatch.setenv(images.NET_LAB_SWITCH, "1")
    assert [name for kind, name in images.net_images() if kind == "lab"] == ["botcheck"]


# --- The live cases' pages -----------------------------------------------------------


def test_the_cap_page_names_more_images_on_another_origin_than_the_crawls_cap():
    status, body, line = S.answer("GET", S.CASES["cap"], BROWSER)
    text = body.decode()
    assert status == 200 and text.count(f'src="{S.ELSEWHERE}/') == S.MANY_IMAGES > 512 and line["cookie"] is False


def test_the_cookie_page_sets_one_cookie_and_every_line_says_whether_a_cookie_came(served):
    status, _, headers = get(served, S.CASES["cookie"], BROWSER)
    assert status == 200 and headers.get("set-cookie") == S.COOKIE
    assert S.answer("GET", "/", {**BROWSER, "Cookie": "botcheck_seen=1"})[2]["cookie"] is True
    assert S.answer("GET", "/", BROWSER)[2]["cookie"] is False


def test_the_hung_page_waits_past_one_step_of_the_crawl():
    source = (ROOT / "containers/browser" / "browse.py").read_text(encoding="utf-8")
    step = int(source.split("STEP_SECONDS = ", 1)[1].split()[0])
    assert S.HUNG_SECONDS > step and S.answer("GET", S.CASES["hung"], BROWSER)[0] == 200


# --- Two pages past the relay's cap, for the live test of what a browser makes of a cut (written unrun) -------


@pytest.mark.parametrize(("case", "says"), [("long", True), ("endless", False)])
def test_each_large_page_is_past_the_relays_cap_and_only_one_says_so(served, monkeypatch, case, says):
    from knight import relaycall

    assert S.LARGE > relaycall.REPLY_MAX and S.answer("GET", S.CASES[case], BROWSER)[0] == 200
    monkeypatch.setattr(S, "LARGE", 200_000)
    status, body, headers = get(served, S.CASES[case], BROWSER)
    text = body.encode() if isinstance(body, str) else body
    assert status == 200 and len(text) >= 200_000 and text.startswith(b"<!doctype html>") and S.HUMAN.encode() in text[:400]
    assert ("content-length" in headers) is says
