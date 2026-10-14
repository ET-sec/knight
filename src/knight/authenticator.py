"""Reaching a passkey: the browser page on localhost, a USB security key, or Windows Hello.

Only the commands that sign import this module: `knight approver add`,
`knight scope sign` and `knight approve`. The gate and the harness verify
offline with `knight.passkey` and never reach an authenticator.

- `browser`: the one-time page in `knight.relay`, for Touch ID on macOS and
  anything a browser can reach.
- `usb`: a security key over the Client to Authenticator Protocol (CTAP),
  through `python-fido2`, on macOS, Windows and Linux.
- `windows`: Windows Hello and security keys through `webauthn.dll`, also
  through `python-fido2`.

`python-fido2` is an optional extra (`pip install knightsec[passkey]`), so a
user who never enrolls a passkey installs nothing for it. Version 2.2.0 or
later is required: it fixes a Windows library search path flaw (CVE-2026-40947).
"""

from __future__ import annotations

import getpass
import importlib
import secrets
import sys
from typing import Any

from knight import passkey
from knight.relay import Relay

METHODS = ("auto", "browser", "usb", "windows")
ORIGIN = "http://localhost"
FIDO2_HINT = "the usb and windows methods need python-fido2 2.2.0 or later: pip install 'knightsec[passkey]'"


def _fido2() -> Any:
    try:
        fido2 = importlib.import_module("fido2")
        importlib.import_module("fido2.client")
        importlib.import_module("fido2.webauthn")
        importlib.import_module("fido2.hid")
    except ImportError as exc:
        raise passkey.PasskeyError(FIDO2_HINT) from exc
    from importlib.metadata import version

    major, minor = (int(p) for p in version("fido2").split(".")[:2])
    if (major, minor) < (2, 2):
        raise passkey.PasskeyError(f"python-fido2 {version('fido2')} is too old; {FIDO2_HINT}")
    return fido2


def pick(method: str) -> str:
    """`auto` means Windows Hello on Windows, a plugged-in security key if one answers, and the browser otherwise."""
    if method not in METHODS:
        raise passkey.PasskeyError(f"authenticator {method!r} is not one of {', '.join(METHODS)}")
    if method != "auto":
        return method
    if sys.platform == "win32":
        return "windows"
    try:
        _fido2()
        from fido2.hid import CtapHidDevice

        if next(iter(CtapHidDevice.list_devices()), None) is not None:
            return "usb"
    except (passkey.PasskeyError, OSError):
        pass
    return "browser"


class _Prompts:
    """What python-fido2 asks the person while it talks to a security key."""

    def prompt_up(self) -> None:
        print("touch your security key", file=sys.stderr, flush=True)

    def request_pin(self, permissions: Any, rp_id: str | None) -> str:
        return getpass.getpass("security key PIN: ")

    def request_uv(self, permissions: Any, rp_id: str | None) -> bool:
        print("verify on your security key (fingerprint or PIN)", file=sys.stderr, flush=True)
        return True


def _client(method: str) -> Any:
    _fido2()
    from fido2.client import DefaultClientDataCollector

    collector = DefaultClientDataCollector(ORIGIN)
    if method == "windows":
        from fido2.client.windows import WindowsClient

        if not WindowsClient.is_available():
            raise passkey.PasskeyError("Windows Hello is not available on this machine")
        return WindowsClient(collector)
    from fido2.client import Fido2Client
    from fido2.hid import CtapHidDevice

    device = next(iter(CtapHidDevice.list_devices()), None)
    if device is None:
        raise passkey.PasskeyError("no security key is plugged in; plug one in, or use --authenticator browser")
    return Fido2Client(device, collector, user_interaction=_Prompts())


def creation_options(name: str, challenge: bytes, device_bound: bool, attestation: bool) -> dict[str, Any]:
    """Options for a new credential, all base64url, the same for the page and for python-fido2."""
    selection: dict[str, Any] = {"userVerification": "required", "residentKey": "preferred"}
    if device_bound:
        # A security key is device-bound; the hint asks the browser to offer one first.
        selection["authenticatorAttachment"] = "cross-platform"
    return {
        "challenge": passkey.b64url(challenge),
        "rp": {"id": passkey.RP_ID, "name": "Knight"},
        "user": {"id": passkey.b64url(secrets.token_bytes(16)), "name": name, "displayName": name},
        "pubKeyCredParams": [{"type": "public-key", "alg": a} for a in (passkey.ES256, passkey.ED25519_ALG, passkey.EDDSA, passkey.RS256)],
        "authenticatorSelection": selection,
        # Attestation tells the relying party the authenticator's model. It is asked for only when the scope requires it.
        "attestation": "direct" if attestation else "none",
        "hints": ["security-key"] if device_bound else [],
    }


def register(method: str, name: str, challenge: bytes, device_bound: bool = False, attestation: bool = False, summary: str = "") -> dict[str, Any]:
    """Create a credential; return the raw registration for `passkey.verify_registration`."""
    options = creation_options(name, challenge, device_bound, attestation)
    method = pick(method)
    if method == "browser":
        return Relay("create", options, summary or f"add the passkey {name!r} to Knight").wait()
    from fido2.webauthn import PublicKeyCredentialCreationOptions

    result = _client(method).make_credential(PublicKeyCredentialCreationOptions.from_dict(options))
    return {
        "attestation_object": passkey.b64url(bytes(result.response.attestation_object)),
        "client_data_json": passkey.b64url(bytes(result.response.client_data)),
    }


def sign(method: str, document: bytes, approvers: list[dict[str, Any]], summary: str) -> dict[str, Any]:
    """Ask for an assertion over `document` from one of `approvers`, after showing the summary in the terminal."""
    if not approvers:
        raise passkey.PasskeyError("no approver is listed to sign with")
    print(f"passkey signature for: {summary}", file=sys.stderr, flush=True)
    options = passkey.assertion_options(document, approvers)
    method = pick(method)
    if method == "browser":
        answer = Relay("get", options, summary).wait()
    else:
        from fido2.webauthn import PublicKeyCredentialRequestOptions

        request = {**options, "allowCredentials": [{"type": "public-key", "id": c} for c in options["allowCredentials"]]}
        response = _client(method).get_assertion(PublicKeyCredentialRequestOptions.from_dict(request)).get_response(0)
        answer = {
            "credential_id": passkey.b64url(bytes(response.raw_id)),
            "authenticator_data": passkey.b64url(bytes(response.response.authenticator_data)),
            "client_data_json": passkey.b64url(bytes(response.response.client_data)),
            "signature": passkey.b64url(bytes(response.response.signature)),
        }
    # Checked here as well as at use, so a wrong answer fails now, in front of the person.
    passkey.verify_assertion(answer, document, approvers)
    return answer


def signer(method: str) -> Any:
    """A `scope.PasskeySigner` bound to one method."""
    return lambda document, approvers, summary: sign(method, document, approvers, summary)
