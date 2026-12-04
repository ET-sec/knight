"""trust.context: the TLS settings every request of the owner's proof uses, and the refusals of a bundle that cannot load.

Acronyms: Transport Layer Security (TLS), Secure Hash Algorithm 256 (SHA-256), Privacy-Enhanced Mail (PEM).
"""

from __future__ import annotations

import hashlib
import os
import ssl
import threading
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


def test_the_chosen_context_needs_tls_1_3_and_the_rest_of_the_settings():
    # Failed before: one context, TLS 1.2 or later, served every
    # host. The hosts Knight chooses (the resolvers it ships, the release hosts its trust rows pin) get TLS 1.3; the
    # 1.2 context stays for the far ends Knight does not choose (RDAP, the well-known file, the dead man's switch).
    for ctx in (trust.chosen_context(), trust.chosen_context(cafile=trust.folder() / trust.CA_BUNDLE)):
        assert ctx.minimum_version == ssl.TLSVersion.TLSv1_3
        assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname is True
    assert len(trust.chosen_context().get_ca_certs()) == len(trust.context().get_ca_certs()) > 100


def test_the_resolvers_knight_chooses_are_the_pinned_list():
    # One parser of resolvers.toml, in the file's order; authorize.shipped_resolvers reads it through this.
    from knight import authorize

    assert trust.resolver_urls() == ("https://cloudflare-dns.com/dns-query", "https://dns.google/dns-query")
    assert authorize.shipped_resolvers() == list(trust.resolver_urls(authorize.data_dir()))


def test_shipped_resolvers_is_read_through_the_one_parser(monkeypatch):
    # Failed before: authorize parsed resolvers.toml with a parser of its own, which could drift from trust's.
    from knight import authorize

    monkeypatch.setattr(trust, "resolver_urls", lambda where=None: ("https://one.test/dns-query",))
    assert authorize.shipped_resolvers() == ["https://one.test/dns-query"]


class _NoTls13:
    """A context of a runtime whose TLS library lacks TLS 1.3: asking for it as the floor raises ValueError. A proxy
    over a real context, handed to trust.py alone through a copy of its ssl module: patching ssl.SSLContext itself
    would break the ssl module's own properties, which look that name up."""

    def __init__(self, protocol):
        object.__setattr__(self, "_real", ssl.SSLContext(protocol))

    def __setattr__(self, name, value):
        if name == "minimum_version" and value == ssl.TLSVersion.TLSv1_3:
            raise ValueError("unsupported protocol version")
        setattr(self._real, name, value)

    def __getattr__(self, name):
        return getattr(self._real, name)


def test_a_runtime_without_tls_1_3_is_a_trust_error(monkeypatch):
    # Failed before: the ValueError left trust as itself, which supply's TrustError handler did not catch.
    import types

    monkeypatch.setattr(trust, "ssl", types.SimpleNamespace(**{**vars(ssl), "SSLContext": _NoTls13}))
    with pytest.raises(trust.TrustError, match="TLS 1.3"):
        trust.chosen_context()
    assert trust.context().minimum_version == ssl.TLSVersion.TLSv1_2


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


def test_a_pinned_file_is_read_only_as_a_regular_file_with_no_link_followed(tmp_path):
    """A link to the right bytes, a folder and a file too large are refused, each with the file's
    path, as the admission checks refuse a batch file."""
    data = (trust.folder() / trust.CA_BUNDLE).read_bytes()
    (tmp_path / "real.pem").write_bytes(data)
    linked = tmp_path / "linked"
    linked.mkdir()
    (linked / trust.CA_BUNDLE).symlink_to(tmp_path / "real.pem")
    with pytest.raises(trust.TrustError, match=f"cannot read {str(linked / trust.CA_BUNDLE)!r}: "):
        trust.verified(trust.CA_BUNDLE, linked)
    folder = tmp_path / "folder"
    (folder / trust.CA_BUNDLE).mkdir(parents=True)
    with pytest.raises(trust.TrustError, match="it is not a regular file"):
        trust.verified(trust.CA_BUNDLE, folder)


def test_a_pinned_file_larger_than_the_cap_is_refused_even_when_its_hash_matches(tmp_path, monkeypatch):
    big = b"#" * (8 * 1024 * 1024)
    path = _bundle(tmp_path, monkeypatch, big)
    with pytest.raises(trust.TrustError, match="it is larger than") as refused:
        trust.verified(trust.CA_BUNDLE, tmp_path)
    assert str(refused.value) == f"cannot read {str(path)!r}: it is larger than {trust.MAX_BYTES} bytes"
    assert path.read_bytes() == big


def test_a_fifo_in_place_of_a_pinned_file_is_refused_at_once_with_no_wait_for_a_writer(tmp_path):
    os.mkfifo(tmp_path / trust.CA_BUNDLE, 0o600)
    got: list[BaseException] = []

    def read() -> None:
        try:
            trust.verified(trust.CA_BUNDLE, tmp_path)
        except BaseException as exc:  # noqa: BLE001 - the test reads what it raised
            got.append(exc)

    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    reader.join(5)
    waited = reader.is_alive()
    if waited:
        os.close(os.open(tmp_path / trust.CA_BUNDLE, os.O_WRONLY | os.O_NONBLOCK))
        reader.join(5)
    assert not waited, "trust.verified waited on a FIFO for a writer"
    assert len(got) == 1 and isinstance(got[0], trust.TrustError) and "it is not a regular file" in str(got[0])
