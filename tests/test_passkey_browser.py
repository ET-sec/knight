"""The passkey page in a real browser (opt-in: KNIGHT_BROWSER_TESTS=1).

Chromium runs headless with Chrome's virtual authenticator, which signs with
a real ES256 key through the browser's own WebAuthn code, so the page, the
relay and the verifier are proven together without hardware. It needs
Node.js and the repository's Playwright (`npm ci`). A real security key and
Touch ID stay manual checks.
"""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from knight import approval, audit, cli, passkey, relay, run, scope
from test_decision import keys  # noqa: F401 - fixture

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "scope" / "lab.yaml"
pytestmark = pytest.mark.skipif(
    os.environ.get("KNIGHT_BROWSER_TESTS") != "1" or shutil.which("node") is None or not (ROOT / "node_modules" / "playwright").exists(),
    reason="set KNIGHT_BROWSER_TESTS=1 with node and npm ci done",
)


@pytest.fixture
def browser(monkeypatch):
    proc = subprocess.Popen(["node", str(ROOT / "tests" / "live" / "webauthn_page.mjs")], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, cwd=ROOT)
    opened = []

    def open_browser(url):
        opened.append(url)
        proc.stdin.write(url + "\n")
        proc.stdin.flush()

    monkeypatch.setattr(relay.webbrowser, "open", open_browser)
    yield opened
    proc.stdin.close()
    proc.wait(timeout=30)


def test_enroll_sign_and_approve_through_a_real_browser(tmp_path, keys, browser, capsys):
    path = tmp_path / "scope.yaml"
    shutil.copy(EXAMPLE, path)
    assert cli.main(["approver", "add", str(path), "--key", str(keys[0]), "--name", "chromium", "--authenticator", "browser", "--yes"]) == 0
    # One page to create the passkey, one to sign the scope with it.
    assert len(browser) == 2
    entry = scope.load(path)["approvers"][0]
    assert entry["name"] == "chromium" and entry["rp_id"] == "localhost" and entry["alg"] == passkey.ES256
    verified = scope.verify(path, keys[1])
    assert [e["kind"] for e in audit.read("lab-001")] == ["approver_added", "passkey_policy"]
    # An nmap scan: knight approve --call dry-runs the call, and knight run refuses metasploit, a grandfathered tool.
    scan = {"engagement": "lab-001", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": "juice-shop.lab.test", "inputs": {"port_profile": "top100"}}
    call = run.execute(dict(scan), verified, keys[1], dry_run=True).call
    call_file = tmp_path / "call.json"
    call_file.write_text(json.dumps(scan | {"args_sha256": call["args_sha256"]}))
    out = tmp_path / "approval.json"
    assert cli.main(["approve", "--scope", str(path), "--key", str(keys[0]), "--call", str(call_file), "--out", str(out), "--authenticator", "browser"]) == 0
    assert len(browser) == 3
    got = approval.verify(json.loads(out.read_text()), call, "operator-1", keys[1], verified)
    assert got["signer"]["kind"] == "webauthn" and got["signer"]["name"] == "chromium"


def test_the_page_tells_the_person_when_someone_else_answered_first():
    import http.client

    from knight import authenticator
    from softauth import SoftAuthenticator

    challenge = __import__("os").urandom(32)
    r = relay.Relay("create", authenticator.creation_options("me", challenge, False, False), "add me", timeout=20, validate=lambda a: passkey.verify_registration(a, challenge, "me", roots=[]))
    proc = subprocess.Popen(["node", str(ROOT / "tests" / "live" / "webauthn_race.mjs")], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, cwd=ROOT)

    def open_browser(url):
        proc.stdin.write(url + "\n")
        proc.stdin.flush()
        assert proc.stdout.readline().strip() == "loaded"
        # Someone who read the one-time path answers first with a passkey of their own.
        evil = SoftAuthenticator(aaguid=bytes(16)).register(challenge, origin=r.origin)
        c = http.client.HTTPConnection("127.0.0.1", r.port)
        c.request("POST", f"/{r.token}/result", body=json.dumps(evil), headers={"Host": f"localhost:{r.port}", "Origin": r.origin, "Content-Type": "application/json"})
        assert c.getresponse().status == 200

    r.wait(open_browser)
    proc.stdin.write("click\n")
    proc.stdin.flush()
    out = proc.communicate(timeout=60)[0]
    assert "Knight did not take this answer" in out
