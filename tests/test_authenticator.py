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

pytestmark = pytest.mark.usefixtures("threads_end_with_their_test")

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
    r.start()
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
        assert request(r, "POST", good, {"credential_id": "b"})[0] == 409
        assert request(r, "GET", f"/{r.token}/")[0] == 404
    finally:
        r.stop()


def test_relay_reports_a_browser_refusal_and_a_timeout(capsys):
    r = relay.Relay("get", {"challenge": "x"}, "s")
    opener = browse(lambda req: {"error": "NotAllowedError", "page": req["page"]})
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
    # No attachment filter, so Windows Hello stays possible for a device-bound passkey; the hint asks for a security key first.
    assert seen["create"].attestation == "direct" and seen["create"].authenticator_selection.authenticator_attachment is None
    assert [h.value for h in seen["create"].hints] == ["security-key"]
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
        def __init__(self, kind, options, summary, validate=None):
            calls.append((kind, summary))
            self.options = options
            self.validate = validate

        def wait(self):
            if calls[-1][0] == "create":
                answer = auth.register(passkey.unb64url(self.options["challenge"], "c"))
            else:
                answer = auth.assertion(DOC)
            # The relay is handed a check that only this command's own challenge passes.
            self.validate(answer)
            with pytest.raises(passkey.PasskeyError):
                self.validate(SoftAuthenticator().assertion(b"other") if calls[-1][0] == "get" else SoftAuthenticator().register(b"x" * 32))
            return answer

    monkeypatch.setattr(authenticator, "Relay", FakeRelay)
    challenge = os.urandom(32)
    passkey.verify_registration(authenticator.register("browser", "mac", challenge), challenge, "mac", roots=[])
    authenticator.sign("browser", DOC, [approver], "approve it")
    assert calls == [("create", "add the passkey 'mac' to Knight"), ("get", "approve it")]


def test_a_page_of_lines_keeps_its_lines_and_no_field_writes_one_of_its_own():
    # Failed before: the page got one paragraph, and a long word ran out of its box.
    assert authenticator.shown(["one", "two\nrank 9 on other.lab.test", "\u202eab"]) == "one\ntwo\\x0arank 9 on other.lab.test\n\\u202eab"
    assert authenticator.shown("one\ntwo") == "one\\x0atwo"
    [box] = [line for line in relay.PAGE.splitlines() if line.startswith("pre ")]
    assert "white-space: pre-wrap;" in box and "overflow-wrap: anywhere;" in box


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


def test_the_fido2_version_is_read_before_fido2_is_imported(monkeypatch):
    imported = []
    real = authenticator.importlib.import_module
    monkeypatch.setattr(authenticator.importlib, "import_module", lambda name: imported.append(name) or real(name))
    for found, why in (("1.2.0", "1.2.0 is too old"), ("dev", "cannot be read"), (None, "pip install")):
        def version(name, found=found):
            if found is None:
                raise authenticator.metadata.PackageNotFoundError(name)
            return found
        monkeypatch.setattr(authenticator.metadata, "version", version)
        with pytest.raises(passkey.PasskeyError, match=why):
            authenticator.register("usb", "k", os.urandom(32))
    assert imported == []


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


# --- More cases -----------------------------------------------------------------------


def test_the_relay_holds_both_loopback_addresses():
    r = relay.Relay("get", {"challenge": "x"}, "s")
    try:
        assert {s.socket.family for s in r.servers} == {relay.socket.AF_INET, relay.socket.AF_INET6}
        # No other program can take [::1] on the page's port, so `localhost` always reaches Knight.
        squat = relay.socket.socket(relay.socket.AF_INET6, relay.socket.SOCK_STREAM)
        squat.setsockopt(relay.socket.SOL_SOCKET, relay.socket.SO_REUSEADDR, 1)
        with pytest.raises(OSError):
            squat.bind(("::1", r.port))
        squat.close()
    finally:
        r.stop()


def test_the_page_answers_on_ipv6_loopback_too():
    auth = SoftAuthenticator()
    approver = auth.approver()
    r = relay.Relay("get", passkey.assertion_options(DOC, [approver]), "s", validate=lambda a: passkey.verify_assertion(a, DOC, [approver]))

    def open_browser(url):
        def go():
            conn = http.client.HTTPConnection("::1", r.port, timeout=5)
            body = json.dumps(auth.assertion(DOC, origin=r.origin))
            conn.request("POST", f"/{r.token}/result", body=body, headers={"Host": f"localhost:{r.port}", "Origin": r.origin, "Content-Type": "application/json"})
            conn.getresponse().read()
            conn.close()
        threading.Thread(target=go, daemon=True).start()

    passkey.verify_assertion(r.wait(open_browser), DOC, [approver])


def test_a_taken_ipv6_port_moves_the_relay_to_another(monkeypatch):
    real = relay._Loopback6.server_bind
    tries = []

    def taken_once(self):
        tries.append(self.server_address[1])
        if len(tries) == 1:
            raise OSError(relay.errno.EADDRINUSE, "taken")
        real(self)

    monkeypatch.setattr(relay._Loopback6, "server_bind", taken_once)
    r = relay.Relay("get", {"challenge": "x"}, "s")
    r.stop()
    assert len(tries) == 2 and len(r.servers) == 2


def test_no_ipv6_loopback_means_one_server(monkeypatch):
    def none(self):
        raise OSError(relay.errno.EADDRNOTAVAIL, "no ::1 here")

    monkeypatch.setattr(relay._Loopback6, "server_bind", none)
    r = relay.Relay("get", {"challenge": "x"}, "s")
    r.stop()
    assert len(r.servers) == 1


def test_the_relay_gives_up_when_ipv6_is_always_taken(monkeypatch):
    def taken(self):
        raise OSError(relay.errno.EADDRINUSE, "taken")

    monkeypatch.setattr(relay._Loopback6, "server_bind", taken)
    with pytest.raises(passkey.PasskeyError, match="could not hold both loopback addresses"):
        relay.Relay("get", {"challenge": "x"}, "s")


def test_a_slow_answer_cannot_overwrite_the_first(capsys):
    r = relay.Relay("create", {"challenge": "x"}, "s", timeout=10)
    late = {}

    def open_browser(url):
        evil = b'{"attestation_object":"EVIL","client_data_json":"EVIL"}'
        s = relay.socket.create_connection(("127.0.0.1", r.port))
        s.sendall(f"POST /{r.token}/result HTTP/1.1\r\nHost: localhost:{r.port}\r\nOrigin: {r.origin}\r\nContent-Type: application/json\r\nContent-Length: {len(evil)}\r\n\r\n".encode() + evil[:-1])

        def go():
            import time

            time.sleep(0.2)
            request(r, "POST", f"/{r.token}/result", {"attestation_object": "GOOD", "client_data_json": "GOOD"})
            s.sendall(evil[-1:])
            late["status"] = s.recv(200).split(b"\r\n")[0]
            s.close()

        threading.Thread(target=go, daemon=True).start()

    answer = r.wait(open_browser)
    assert answer == {"attestation_object": "GOOD", "client_data_json": "GOOD"}
    for _ in range(50):
        if "status" in late:
            break
        threading.Event().wait(0.05)
    assert b"409" in late["status"]


def test_an_answer_that_does_not_verify_is_never_taken():
    auth = SoftAuthenticator()
    approver = auth.approver()
    r = relay.Relay("get", {"challenge": "x"}, "s", timeout=5, validate=lambda a: passkey.verify_assertion(a, DOC, [approver]))
    r.start()
    try:
        good = f"/{r.token}/result"
        assert request(r, "POST", good, SoftAuthenticator().assertion(DOC, origin=r.origin))[0] == 400
        assert not r.claimed
        assert request(r, "POST", good, auth.assertion(DOC, origin=r.origin))[0] == 200
    finally:
        r.stop()


def test_the_reply_is_sent_before_the_command_is_told(monkeypatch):
    """Lesson K5: when the command learns of the answer, the browser's reply is already written."""
    events = []
    made = relay.Relay._handler

    def recording(self):
        handler = made(self)

        class Recorded(handler):
            def _send(self, *args, **kwargs):
                super()._send(*args, **kwargs)
                events.append("reply written")

        return Recorded

    # The order is taken on the server side, so a slow loopback cannot make the test fail or pass by luck.
    monkeypatch.setattr(relay.Relay, "_handler", recording)
    r = relay.Relay("get", {"challenge": "x"}, "s", timeout=5)
    client = relay.socket.create_connection(("127.0.0.1", r.port))

    class Spy(threading.Event):
        def set(self):
            events.append("command told")
            super().set()

    r.done = Spy()
    body = b'{"credential_id":"a"}'

    def open_browser(url):
        client.sendall(f"POST /{r.token}/result HTTP/1.1\r\nHost: localhost:{r.port}\r\nOrigin: {r.origin}\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body)

    assert r.wait(open_browser) == {"credential_id": "a"}
    client.settimeout(5)
    reply = client.recv(4096)
    client.close()
    assert events == ["reply written", "command told"]
    assert reply.startswith(b"HTTP/1.0 200")


def test_summaries_are_shown_with_control_characters_escaped(monkeypatch, capsys):
    auth = SoftAuthenticator()
    approver = auth.approver()
    pages = []

    class FakeRelay:
        def __init__(self, kind, options, summary, validate=None):
            pages.append(summary)

        def wait(self):
            return auth.assertion(DOC)

    monkeypatch.setattr(authenticator, "Relay", FakeRelay)
    authenticator.sign("browser", DOC, [approver], "rank 1 on juice-shop\x1b[2K\rrank 1 on harmless ‮txt.exe")
    err = capsys.readouterr().err
    assert "\x1b" not in err and "‮" not in err and "\\x1b" in err and "\\u202e" in err
    assert "\x1b" not in pages[0] and "‮" not in pages[0]


def test_registration_summary_and_name_are_escaped(monkeypatch):
    auth = SoftAuthenticator()
    seen = []

    class FakeRelay:
        def __init__(self, kind, options, summary, validate=None):
            seen.append((options["user"]["name"], summary))
            self.options = options

        def wait(self):
            return auth.register(passkey.unb64url(self.options["challenge"], "c"))

    monkeypatch.setattr(authenticator, "Relay", FakeRelay)
    authenticator.register("browser", "key\x1b[31m", os.urandom(32))
    assert all("\x1b" not in part for part in seen[0])


def test_fido2_client_errors_become_refusals(fake_fido2, monkeypatch):
    import fido2.client

    _, _, Client = fake_fido2

    def broken(self, options):
        raise fido2.client.ClientError(fido2.client.ClientError.ERR.TIMEOUT)

    monkeypatch.setattr(Client, "make_credential", broken)
    monkeypatch.setattr(Client, "get_assertion", broken)
    with pytest.raises(passkey.PasskeyError, match="did not create a passkey"):
        authenticator.register("usb", "k", os.urandom(32))
    with pytest.raises(passkey.PasskeyError, match="did not sign"):
        authenticator.sign("usb", DOC, [SoftAuthenticator().approver()], "s")

    def refused(self, options):
        raise passkey.PasskeyError("own words")

    monkeypatch.setattr(Client, "make_credential", refused)
    with pytest.raises(passkey.PasskeyError, match="own words"):
        authenticator.register("usb", "k", os.urandom(32))


def test_creation_options_for_a_device_bound_passkey():
    o = authenticator.creation_options("k", b"\x01" * 32, True, False)
    assert "authenticatorAttachment" not in o["authenticatorSelection"] and o["hints"] == ["security-key"]


# --- And more -------------------------------------------------------------------------


def test_a_refusal_must_come_from_the_page():
    r = relay.Relay("get", {"challenge": "x"}, "s", timeout=5)
    r.start()
    try:
        good = f"/{r.token}/result"
        assert request(r, "POST", good, {"error": "NotAllowedError"})[0] == 400
        assert request(r, "POST", good, {"error": "NotAllowedError", "page": "guess"})[0] == 400
        assert not r.claimed
        assert request(r, "POST", good, {"error": "NotAllowedError", "page": r.page_token})[0] == 200
        assert r.claimed
    finally:
        r.stop()


def test_a_validator_that_crashes_is_a_refusal():
    reached = []

    def boom(answer):
        reached.append(answer["credential_id"])
        raise TypeError("a certificate library bug")

    r = relay.Relay("get", {"challenge": "x"}, "s", timeout=5, validate=boom)
    r.start()
    try:
        assert request(r, "POST", f"/{r.token}/result", from_the_page(r, "a"))[0] == 400
        assert reached == ["a"], "the check itself was never asked"
        assert not r.claimed
    finally:
        r.stop()


def from_the_page(r, credential_id):
    """An answer the open page itself asked for: it names the page, and nothing else of it is good."""
    return {"credential_id": credential_id, "client_data_json": passkey.b64url(json.dumps({"origin": r.origin}).encode())}


def test_an_answer_still_being_checked_at_the_timeout_never_lands():
    release = threading.Event()
    entered = threading.Event()

    def slow(answer):
        entered.set()
        release.wait(5)

    r = relay.Relay("get", {"challenge": "x"}, "s", timeout=1, validate=slow)
    result = {}

    def open_browser(url):
        def go():
            result["status"] = request(r, "POST", f"/{r.token}/result", from_the_page(r, "late"))[0]
        threading.Thread(target=go, daemon=True).start()

    worker = threading.Thread(target=lambda: result.setdefault("error", pytest.raises(passkey.PasskeyError, r.wait, open_browser)), daemon=True)
    worker.start()
    assert entered.wait(5)
    worker.join(5)
    release.set()
    for _ in range(100):
        if "status" in result:
            break
        threading.Event().wait(0.05)
    assert result["status"] == 409 and r.answer is None


def test_the_page_says_when_its_answer_was_not_taken():
    page = relay.Relay("create", {"challenge": "x"}, "s").page
    assert b"Knight did not take this answer" in page and b"} catch (e) {" in page
    assert b"Your new passkey's ID starts with" in page


def test_windows_binds_exclusively(monkeypatch):
    monkeypatch.setattr(relay.sys, "platform", "win32")
    # SO_REUSEADDR stands in for SO_EXCLUSIVEADDRUSE, which only Windows has; the call is what is tested.
    monkeypatch.setattr(relay, "EXCLUSIVE", relay.socket.SO_REUSEADDR)
    r = relay.Relay("get", {"challenge": "x"}, "s")
    try:
        assert all(s.socket.getsockopt(relay.socket.SOL_SOCKET, relay.socket.SO_REUSEADDR) for s in r.servers)
    finally:
        r.stop()


def test_wsl_is_warned(monkeypatch, tmp_path, capsys):
    version = tmp_path / "version"
    version.write_text("Linux version 6.6-microsoft-standard-WSL2")
    monkeypatch.setattr(authenticator, "PROC_VERSION", str(version))
    auth = SoftAuthenticator()

    class FakeRelay:
        def __init__(self, kind, options, summary, validate=None):
            pass

        def wait(self):
            return auth.assertion(DOC)

    monkeypatch.setattr(authenticator, "Relay", FakeRelay)
    authenticator.sign("browser", DOC, [auth.approver()], "s")
    assert "looks like WSL" in capsys.readouterr().err
    version.write_text("Linux version 6.8.0-generic")
    authenticator.sign("browser", DOC, [auth.approver()], "s")
    assert "WSL" not in capsys.readouterr().err
    monkeypatch.setattr(authenticator, "PROC_VERSION", str(tmp_path / "missing"))
    authenticator.sign("browser", DOC, [auth.approver()], "s")


def test_an_answer_made_on_another_local_page_is_not_taken():
    """Another program's page on this machine can ask the same passkey over the same challenge; the passkey names the page
    it was asked on, port and all, and while Knight's own page is open that must be Knight's own."""
    auth = SoftAuthenticator()
    approver = auth.approver()
    r = relay.Relay("get", {"challenge": "x"}, "s", timeout=5, validate=lambda a: passkey.verify_assertion(a, DOC, [approver]))
    r.start()
    try:
        at = f"/{r.token}/result"
        for other in (f"http://localhost:{r.port + 1 if r.port < 65535 else 1024}", "http://localhost"):
            assert request(r, "POST", at, auth.assertion(DOC, origin=other))[0] == 400
        for broken in (None, 5, "%%%", passkey.b64url(b"not json"), passkey.b64url(b"[]"), passkey.b64url(b"\xff")):
            assert request(r, "POST", at, {**auth.assertion(DOC, origin=r.origin), "client_data_json": broken})[0] == 400
        assert not r.claimed
        assert request(r, "POST", at, auth.assertion(DOC, origin=r.origin))[0] == 200
    finally:
        r.stop()


def test_a_caller_that_says_nothing_is_let_go(monkeypatch):
    monkeypatch.setattr(relay, "READ_SECONDS", 0.3, raising=False)
    r = relay.Relay("get", {"challenge": "x"}, "s", timeout=5)
    r.start()
    try:
        for said in (b"", f"POST /{r.token}/result HTTP/1.1\r\nHost: localhost:{r.port}\r\nOrigin: {r.origin}\r\nContent-Length: 9\r\n\r\n{{".encode()):
            with relay.socket.create_connection(("127.0.0.1", r.port), timeout=5) as quiet:
                quiet.sendall(said)
                # The end of the connection, not an answer: read before the caller's own five seconds are over.
                assert quiet.recv(64) == b""
        assert not r.claimed
    finally:
        r.stop()


def test_a_path_with_letters_beyond_ascii_is_not_found():
    r = relay.Relay("get", {"challenge": "x"}, "s", timeout=5)
    r.start()
    try:
        for start in ("GET /\xe9/", f"GET /{r.token}/\xe9", "POST /\xe9/result"):
            with relay.socket.create_connection(("127.0.0.1", r.port), timeout=5) as sock:
                sock.sendall(f"{start} HTTP/1.1\r\nHost: localhost:{r.port}\r\nContent-Length: 0\r\n\r\n".encode("latin-1"))
                assert b" 404 " in sock.recv(200)
    finally:
        r.stop()
