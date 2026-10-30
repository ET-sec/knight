"""trust.context: the TLS settings every request of the owner's proof uses, and the refusals of a bundle that cannot load.

Acronyms: Transport Layer Security (TLS), Secure Hash Algorithm 256 (SHA-256), Privacy-Enhanced Mail (PEM).
"""

from __future__ import annotations

import hashlib
import ssl
from pathlib import Path

import pytest

from knight import trust


def _settings(ctx: ssl.SSLContext) -> None:
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True


def test_the_context_needs_tls_1_2_a_checked_certificate_and_the_host_name_with_or_without_a_cafile():
    # The local server tests checked the certificate and the name only indirectly, and nothing read
    # the minimum version, so an edit that lowered it passed the suite.
    _settings(trust.context())
    _settings(trust.context(cafile=trust.folder() / trust.CA_BUNDLE))


def _bundle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, data: bytes) -> Path:
    """A bundle of `data` in a folder of its own, pinned to its own SHA-256 so only its contents can refuse."""
    (tmp_path / trust.CA_BUNDLE).write_bytes(data)
    monkeypatch.setattr(trust, "folder", lambda: tmp_path)
    monkeypatch.setitem(trust.PINNED, trust.CA_BUNDLE, hashlib.sha256(data).hexdigest())
    return tmp_path / trust.CA_BUNDLE


def test_a_bundle_with_no_certificate_is_refused(tmp_path, monkeypatch):
    path = _bundle(tmp_path, monkeypatch, b"# a comment line and nothing else\n")
    with pytest.raises(trust.TrustError, match=f"{path} holds no certificate"):
        trust.context()


def test_a_bundle_whose_certificate_does_not_parse_is_refused(tmp_path, monkeypatch):
    path = _bundle(tmp_path, monkeypatch, b"-----BEGIN CERTIFICATE-----\nAAAAAAAAAAAAAAAA\n-----END CERTIFICATE-----\n")
    with pytest.raises(trust.TrustError, match=f"{path} does not load"):
        trust.context()
