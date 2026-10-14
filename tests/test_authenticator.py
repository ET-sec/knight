"""Reaching a passkey: the localhost relay page and the python-fido2 paths (decision 0013).

The relay is driven here by a client that plays the browser's part with the
software authenticator. A real browser run is in tests/test_passkey_browser.py
(opt-in), and a real security key stays a manual check.
"""

import http.client
import json
import os
import sys
import threading
import types

import pytest

from knight import authenticator, passkey, relay
from softauth import SoftAuthenticator

DOC = b'{"approval":"x"}'


def request(r, method, path, body=None, host=None, origin=None, length=None):
    conn = http.client.HTTPConnection("127.0.0.1", r.port, timeout=5)
    headers = {"Host": host or f"localhost:{r.port}"}
    if origin is not False:
        headers["Origin"] = origin or r.origin
    data = json.dumps(body).encode() if isinstance(body, (dict, list)) else body
    if data is not None:
        headers["Content-Length"] = str(len(data) if length is None else length)
        headers["Content-Type"] = "application/json"
    conn.request(method, path, body=data, headers=headers)
    resp = conn.getresponse()
    out = resp.status, dict(resp.getheaders()), resp.read()
    conn.close()
    return out


def browse(answer_for):
    """An open_browser stand-in: loads the page, then posts what `answer_for(request)` returns."""

    def open_browser(url):
        def go():
            r = open_browser.relay
            status, headers, page = request(r, "GET", f"/{r.token}/")
            open_browser.seen = (status, headers, page)
            start = page.index(b'id="request">') + len(b'id="request">')
            req = json.loads(page[start : page.index(b"</script>", start)])
            open_browser.result = request(r, "POST", f"/{r.token}/result", answer_for(req))

        open_browser.thread = threading.Thread(target=go, daemon=True)
        open_browser.thread.start()

    return open_browser


def test_relay_get_round_trip():
    auth = SoftAuthenticator()
    approver = auth.approver()
    r = relay.Relay("get", passkey.assertion_options(DOC, [approver]), "approve </script><b>x</b>")
    opener = browse(lambda req: auth.assertion(DOC, origin=r.origin) if req["options"]["challenge"] == passkey.b64url(passkey.challenge_for(DOC)) else {})
    opener.relay = r
    answer = r.wait(opener)
    passkey.verify_assertion(answer, DOC, [approver])
    status, headers, page = opener.seen
    assert status == 200 and "script-src 'nonce-" in headers["Content-Security-Policy"] and headers["Cache-Control"] == "no-store"
    # The summary cannot close the data block early.
    assert b"</script><b>" not in page and b"\\u003c/script>" in page
    opener.thread.join(5)
    assert opener.result[0] == 200


def test_relay_create_round_trip():
    auth = SoftAuthenticator()
    challenge = os.urandom(32)
    r = relay.Relay("create", authenticator.creation_options("key", challenge, False, False), "add key")
    opener = browse(lambda req: auth.register(challenge, origin=r.origin))
    opener.relay = r
    entry = passkey.verify_registration(r.wait(opener), challenge, "key", roots=[])
    assert entry["name"] == "key" and b"Create passkey" in opener.seen[2]


def test_relay_refuses_strangers_and_takes_one_answer():
    r = relay.Relay("get", {"challenge": "x"}, "s", timeout=5)
    thread = threading.Thread(target=r.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    try:
        good = f"/{r.token}/result"
        assert request(r, "GET", f"/{r.token}/", host="evil.test")[0] == 404
        assert request(r, "GET", "/other/")[0] == 404
        assert request(r, "POST", f"/{r.token}/", {"a": 1})[0] == 404
        assert request(r, "POST", good, {"a": 1}, origin="http://evil.test")[0] == 403
        assert request(r, "POST", good, {"a": 1}, origin=False)[0] == 403
        assert request(r, "POST", good, b"{}", length="x")[0] == 400
        assert request(r, "POST", good, b"", length=0)[0] == 413
        assert request(r, "POST", good, b"x" * (relay.MAX_BODY + 1))[0] == 413
        assert request(r, "POST", good, b"\xff\xfe")[0] == 400
        assert request(r, "POST", good, [1])[0] == 400
        assert not r.done.is_set()
        assert request(r, "POST", good, {"credential_id": "a"})[0] == 200
        # The server answers first and marks itself done just after (lesson K5).
        assert r.done.wait(5) and r.answer == {"credential_id": "a"}
        assert request(r, "POST", good, {"credential_id": "b"})[0] == 404
        assert request(r, "GET", f"/{r.token}/")[0] == 404
    finally:
        r.server.shutdown()
        r.server.server_close()


def test_relay_reports_a_browser_refusal_and_a_timeout(capsys):
    r = relay.Relay("get", {"challenge": "x"}, "s")
    opener = browse(lambda req: {"error": "NotAllowedError"})
    opener.relay = r
    with pytest.raises(passkey.PasskeyError, match="did not sign: NotAllowedError"):
        r.wait(opener)
    late = relay.Relay("get", {"challenge": "x"}, "s", timeout=0)
    with pytest.raises(passkey.PasskeyError, match="nothing was signed"):
        late.wait(lambda url: None)
    assert "open it yourself" in capsys.readouterr().out
    with pytest.raises(passkey.PasskeyError, match="not create or get"):
        relay.Relay("delete", {}, "s")


# --- choosing and reaching an authenticator ------------------------------------------


class FakeDevice:
    pass


@pytest.fixture
def fake_fido2(monkeypatch):
    """python-fido2's client stood in for by the software authenticator; the options pass through fido2's real types."""
    auth = SoftAuthenticator()
    seen = {}

    class Client:
        def __init__(self, device, collector, user_interaction=None):
            seen["origin"] = collector._origin
            seen["prompts"] = user_interaction

        def make_credential(self, options):
            seen["create"] = options
            reg = auth.register(options.challenge, origin="http://localhost")
            att = passkey.unb64url(reg["attestation_object"], "a")
            cdj = passkey.unb64url(reg["client_data_json"], "c")
            return types.SimpleNamespace(response=types.SimpleNamespace(attestation_object=att, client_data=cdj))

        def get_assertion(self, options):
            seen["get"] = options
            a = auth.assertion(DOC, challenge=options.challenge, origin="http://localhost")
            response = types.SimpleNamespace(
                raw_id=passkey.unb64url(a["credential_id"], "i"),
                response=types.SimpleNamespace(
                    authenticator_data=passkey.unb64url(a["authenticator_data"], "a"),
                    client_data=passkey.unb64url(a["client_data_json"], "c"),
                    signature=passkey.unb64url(a["signature"], "s"),
                ),
            )
            return types.SimpleNamespace(get_response=lambda n: response)

    import fido2.client
    import fido2.hid

    monkeypatch.setattr(fido2.client, "Fido2Client", Client)
    monkeypatch.setattr(fido2.hid.CtapHidDevice, "list_devices", classmethod(lambda cls: iter([FakeDevice()])))
    return auth, seen, Client


def test_usb_register_and_sign_through_python_fido2(fake_fido2, capsys):
    auth, seen, _ = fake_fido2
    challenge = os.urandom(32)
    entry = passkey.verify_registration(authenticator.register("usb", "yubikey", challenge, device_bound=True, attestation=True), challenge, "yubikey", roots=[])
    assert seen["origin"] == "http://localhost"
    assert seen["create"].attestation == "direct" and seen["create"].authenticator_selection.authenticator_attachment == "cross-platform"
    answer = authenticator.signer("usb")(DOC, [entry], "approve rank 1")
    assert passkey.verify_assertion(answer, DOC, [entry]).name == "yubikey"
    assert [c.id for c in seen["get"].allow_credentials] == [passkey.unb64url(entry["credential_id"], "c")]
    assert "passkey signature for: approve rank 1" in capsys.readouterr().err


def test_sign_checks_the_answer_in_front_of_the_person(fake_fido2):
    auth, _, _ = fake_fido2
    challenge = os.urandom(32)
    entry = passkey.verify_registration(authenticator.register("usb", "k", challenge), challenge, "k", roots=[])
    with pytest.raises(passkey.PasskeyError, match="not a listed approver"):
        authenticator.sign("usb", DOC, [SoftAuthenticator().approver()], "s")
    with pytest.raises(passkey.PasskeyError, match="no approver is listed"):
        authenticator.sign("usb", DOC, [], "s")
    assert entry["synced"] is False


def test_browser_method_goes_through_the_relay(monkeypatch):
    auth = SoftAuthenticator()
    approver = auth.approver()
    calls = []

    class FakeRelay:
        def __init__(self, kind, options, summary):
            calls.append((kind, summary))
            self.options = options

        def wait(self):
            if calls[-1][0] == "create":
                return auth.register(passkey.unb64url(self.options["challenge"], "c"))
            return auth.assertion(DOC)

    monkeypatch.setattr(authenticator, "Relay", FakeRelay)
    challenge = os.urandom(32)
    passkey.verify_registration(authenticator.register("browser", "mac", challenge), challenge, "mac", roots=[])
    authenticator.sign("browser", DOC, [approver], "approve it")
    assert calls == [("create", "add the passkey 'mac' to Knight"), ("get", "approve it")]


def test_pick_chooses_a_method(monkeypatch, fake_fido2):
    assert authenticator.pick("browser") == "browser"
    with pytest.raises(passkey.PasskeyError, match="not one of"):
        authenticator.pick("bluetooth")
    assert authenticator.pick("auto") == "usb"
    import fido2.hid

    monkeypatch.setattr(fido2.hid.CtapHidDevice, "list_devices", classmethod(lambda cls: iter([])))
    assert authenticator.pick("auto") == "browser"
    monkeypatch.setattr(authenticator.sys, "platform", "win32")
    assert authenticator.pick("auto") == "windows"


def test_no_security_key_plugged_in(monkeypatch, fake_fido2):
    import fido2.hid

    monkeypatch.setattr(fido2.hid.CtapHidDevice, "list_devices", classmethod(lambda cls: iter([])))
    with pytest.raises(passkey.PasskeyError, match="no security key is plugged in"):
        authenticator.register("usb", "k", os.urandom(32))


def test_windows_hello_path(monkeypatch, fake_fido2):
    _, seen, Client = fake_fido2

    class WindowsClient(Client):
        available = True

        def __init__(self, collector):
            super().__init__(None, collector)

        @classmethod
        def is_available(cls):
            return cls.available

    windows = types.ModuleType("fido2.client.windows")
    windows.WindowsClient = WindowsClient
    monkeypatch.setitem(sys.modules, "fido2.client.windows", windows)
    challenge = os.urandom(32)
    entry = passkey.verify_registration(authenticator.register("windows", "hello", challenge), challenge, "hello", roots=[])
    authenticator.sign("windows", DOC, [entry], "s")
    WindowsClient.available = False
    with pytest.raises(passkey.PasskeyError, match="Windows Hello is not available"):
        authenticator.register("windows", "hello", challenge)


def test_python_fido2_is_optional_and_must_be_recent(monkeypatch):
    real = authenticator.importlib.import_module

    def missing(name):
        if name.startswith("fido2"):
            raise ImportError(name)
        return real(name)

    monkeypatch.setattr(authenticator.importlib, "import_module", missing)
    with pytest.raises(passkey.PasskeyError, match="pip install 'knightsec\\[passkey\\]'"):
        authenticator.register("usb", "k", os.urandom(32))
    assert authenticator.pick("auto") == "browser"
    monkeypatch.setattr(authenticator.importlib, "import_module", real)
    import importlib.metadata

    monkeypatch.setattr(importlib.metadata, "version", lambda name: "1.2.0")
    with pytest.raises(passkey.PasskeyError, match="1.2.0 is too old"):
        authenticator.register("usb", "k", os.urandom(32))


def test_prompts_talk_to_the_person(monkeypatch, capsys):
    p = authenticator._Prompts()
    p.prompt_up()
    assert p.request_uv(None, "localhost") is True
    monkeypatch.setattr(authenticator.getpass, "getpass", lambda prompt: "1234")
    assert p.request_pin(None, "localhost") == "1234"
    err = capsys.readouterr().err
    assert "touch your security key" in err and "fingerprint or PIN" in err


def test_creation_options():
    o = authenticator.creation_options("k", b"\x01" * 32, False, False)
    assert o["attestation"] == "none" and o["hints"] == [] and "authenticatorAttachment" not in o["authenticatorSelection"]
    assert [p["alg"] for p in o["pubKeyCredParams"]] == [-7, -19, -8, -257]
    assert o["rp"] == {"id": "localhost", "name": "Knight"} and o["authenticatorSelection"]["userVerification"] == "required"
