"""The verified fetch: Knight fetches a tool artifact from its official source and keeps it only once it verifies.

`supply.fetch` reaches only the HTTPS hosts the tool's trust row names, redirects included, through a TLS context
built from the pinned certificate bundle (`trust.chosen_context`, TLS 1.3), caps every body, and refuses an artifact whose lock says
it came out less than the row's cooldown ago. For an OpenPGP row the detached signature must verify with the system
`gpgv` against the pinned key alone, and the good signature's primary key must be the row's fingerprint; then the
artifact's SHA-256 must equal the lock's. Only then is it kept, owner-only, at `supply.artifact_path(sha256)` in the
Knight home. A refusal keeps nothing and leaves every earlier artifact as it was.

No test reaches the network: every HTTPS exchange is answered by `FakeHTTPS`, a handler that stands in for urllib's
HTTPS handler and records each address asked for, and the socket layer fails any test that gets past it. The OpenPGP
tests sign with throwaway keys `gpg --batch` makes in a temporary folder; they skip where `gpg` or `gpgv` is missing
and fail under CI instead.
"""

import contextlib
import datetime
import hashlib
import http.client
import io
import os
import shutil
import socket
import types
import ssl
import stat
import subprocess
import tempfile
import threading
import time
import urllib.request
import urllib.response
from pathlib import Path

import pytest

from knight import supply, trust

REPO = Path(__file__).resolve().parents[1]
TODAY = datetime.date(2026, 11, 3)
TARBALL = "https://nmap.org/dist/nmap-7.993.tar.bz2"
SIGNATURE = "https://nmap.org/dist/sigs/nmap-7.993.tar.bz2.asc"
BODY = b"a stand-in for nmap's source tarball\n" * 64


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# The socket functions as they are before any test patches them, for the one test that dials a server on 127.0.0.1.
_LOOPBACK = (socket.create_connection, socket.getaddrinfo, socket.socket.connect)


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Fail any test whose fetch gets past the fake handler to a real socket."""

    def refuse(*args, **kwargs):
        raise AssertionError("a test reached the network")

    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(socket.socket, "connect", refuse)


class FakeHTTPS(urllib.request.HTTPSHandler):
    """urllib's HTTPS handler with the network taken out: each address answers from `routes`, recorded in `seen`."""

    def __init__(self, routes: dict, context: ssl.SSLContext):
        super().__init__(context=context)
        self.routes = routes
        self.context = context
        self.seen: list[str] = []
        self.read: list[str] = []

    def https_open(self, req):
        url = req.full_url
        self.seen.append(url)
        status, headers, body = self.routes.get(url, (404, {}, b"not found"))
        raw = "".join(f"{k}: {v}\r\n" for k, v in headers.items()) + "\r\n"
        parsed = http.client.parse_headers(io.BytesIO(raw.encode("latin-1")))
        fake = self

        class Body(io.BytesIO):
            def read(self, *args):
                fake.read.append(url)
                return super().read(*args)

        response = urllib.response.addinfourl(Body(body), parsed, url, status)
        response.msg = http.client.responses.get(status, "")
        return response


@pytest.fixture
def https(monkeypatch):
    """Answer the fetch's HTTPS requests from a route table; the fixture's value is the handler, once one is made."""
    made: list[FakeHTTPS] = []
    routes: dict = {}

    def handler(context):
        made.append(FakeHTTPS(routes, context))
        return made[-1]

    monkeypatch.setattr(supply, "_https_handler", handler)

    class Served:
        def __init__(self):
            self.routes = routes

        @property
        def seen(self) -> list[str]:
            return [url for h in made for url in h.seen]

        @property
        def read(self) -> list[str]:
            return [url for h in made for url in h.read]

        @property
        def contexts(self) -> list[ssl.SSLContext]:
            return [h.context for h in made]

    return Served()


class Keys:
    """Two throwaway OpenPGP keys, each in a gpg home of its own: `a` is pinned, `b` is any other key."""

    def __init__(self):
        self.homes: dict[str, str] = {}
        self.public: dict[str, bytes] = {}
        self.fingerprint: dict[str, str] = {}
        for name in ("a", "b"):
            # A short folder: gpg-agent's socket path has a length limit.
            home = tempfile.mkdtemp(prefix="kg")
            os.chmod(home, 0o700)
            self.homes[name] = home
            self.gpg(name, "--quick-gen-key", f"Knight test key {name} <{name}@example.com>", "ed25519", "sign", "never")
            listing = self.gpg(name, "--with-colons", "--list-keys").decode()
            self.fingerprint[name] = next(line.split(":")[9] for line in listing.splitlines() if line.startswith("fpr:"))
            self.public[name] = self.gpg(name, "--armor", "--export", self.fingerprint[name])

    def gpg(self, name: str, *args: str, data: bytes | None = None) -> bytes:
        # No passphrase and the loopback pinentry, so nothing ever prompts.
        argv = ["gpg", "--batch", "--quiet", "--homedir", self.homes[name], "--pinentry-mode", "loopback",
                "--passphrase", "", *args]
        return subprocess.run(argv, input=data, capture_output=True, check=True, timeout=120).stdout

    def sign(self, name: str, data: bytes) -> bytes:
        return self.gpg(name, "--armor", "--detach-sign", "--output", "-", data=data)

    def close(self):
        for home in self.homes.values():
            subprocess.run(["gpgconf", "--homedir", home, "--kill", "all"], capture_output=True, check=False, timeout=60)
            shutil.rmtree(home, ignore_errors=True)


@pytest.fixture(scope="module")
def keys():
    # The tests make keys with gpg and gpgconf from PATH, and supply.verify_openpgp runs the gpgv it finds at one of
    # its fixed paths, never PATH's: a gpgv on PATH alone would let these tests run and fail.
    if shutil.which("gpg") is None or supply.gpgv_path() is None or shutil.which("gpgconf") is None:
        if os.environ.get("CI"):
            pytest.fail(f"gpg and gpgconf on PATH, and gpgv at one of {', '.join(supply.GPGV_PATHS)}, are needed for "
                        "the OpenPGP fetch tests, and CI must run them")
        pytest.skip(f"gpg or gpgconf is not on PATH, or gpgv is at none of {', '.join(supply.GPGV_PATHS)}")
    made = Keys()
    yield made
    made.close()


def row(keys: Keys, pinned: str = "a", identity: str | None = None, **change) -> supply.TrustRow:
    key = keys.public[pinned]
    fields = dict(tool="nmap", kind="openpgp", identity=identity or keys.fingerprint[pinned], key_file="keys/nmap.asc",
                  file_sha256=sha256(key), key=key, hosts=("nmap.org",), second_source=(), cooldown_days=2)
    fields.update(change)
    return supply.TrustRow(**fields)


def entry(body: bytes, identity: str, *, url: str = TARBALL, signature: str = SIGNATURE, size=None,
          released: str = "2026-10-23") -> dict:
    return {"artifacts": [{"name": url.rsplit("/", 1)[-1], "sha256": sha256(body), "size": size, "url": url}],
            "folder": "nmap", "format": supply.LOCK_FORMAT, "released": released, "signature": signature,
            "signer": {"identity": identity, "kind": "openpgp"}, "tier": "repo", "tool": "nmap", "version": "7.993"}


def serve(https, body: bytes, sig: bytes, url: str = TARBALL, signature: str = SIGNATURE) -> None:
    https.routes[url] = (200, {"Content-Length": str(len(body))}, body)
    https.routes[signature] = (200, {}, sig)


def kept() -> dict[str, bytes]:
    """Every file in the artifacts folder, temporary ones included, with its bytes."""
    folder = supply.artifact_path("0" * 64).parent
    if not folder.exists():
        return {}
    return {p.name: p.read_bytes() for p in folder.iterdir()}


def test_a_signed_tarball_whose_sha256_matches_the_lock_is_kept_owner_only(keys, https):
    serve(https, BODY, keys.sign("a", BODY))
    got = supply.fetch(entry(BODY, keys.fingerprint["a"]), row(keys), today=TODAY)
    path = supply.artifact_path(sha256(BODY))
    assert got == {"nmap-7.993.tar.bz2": path}
    assert path.read_bytes() == BODY
    assert path.parent == supply.machine_lock_path().parent / "artifacts"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600 and stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert kept() == {sha256(BODY): BODY}
    assert https.seen == [SIGNATURE, TARBALL]


def test_a_tarball_whose_signature_does_not_verify_is_refused_and_nothing_is_kept(keys, https):
    tampered = BODY.replace(b"nmap", b"nmaq", 1)
    # The lock names the tampered bytes, so only the signature stands between them and the build.
    serve(https, tampered, keys.sign("a", BODY))
    with pytest.raises(supply.FetchError, match="does not verify against the pinned key.*BADSIG"):
        supply.fetch(entry(tampered, keys.fingerprint["a"]), row(keys), today=TODAY)
    assert kept() == {}


def test_a_valid_signature_from_a_key_other_than_the_pinned_one_is_refused(keys, https):
    serve(https, BODY, keys.sign("b", BODY))
    with pytest.raises(supply.FetchError, match="does not verify against the pinned key.*NO_PUBKEY"):
        supply.fetch(entry(BODY, keys.fingerprint["a"]), row(keys), today=TODAY)
    assert kept() == {}
    # The key gpgv holds signed it, and its fingerprint is not the one the row pins.
    with pytest.raises(supply.FetchError, match=f"made by key {keys.fingerprint['b']}"):
        supply.fetch(entry(BODY, keys.fingerprint["a"]), row(keys, pinned="b", identity=keys.fingerprint["a"]),
                     today=TODAY)
    assert kept() == {}


def test_a_missing_signature_file_refuses(keys, https):
    https.routes[TARBALL] = (200, {}, BODY)
    with pytest.raises(supply.FetchError, match=r"nmap's signature: .*\.asc answered 404"):
        supply.fetch(entry(BODY, keys.fingerprint["a"]), row(keys), today=TODAY)
    assert TARBALL not in https.read and kept() == {}
    with pytest.raises(supply.FetchError, match="signature"):
        supply.fetch(entry(BODY, keys.fingerprint["a"], signature=""), row(keys), today=TODAY)
    assert kept() == {}


def test_an_artifact_whose_sha256_differs_from_the_lock_is_refused(keys, https):
    other = BODY + b"one more line\n"
    # A good signature from the pinned key over bytes the lock does not name.
    serve(https, other, keys.sign("a", other))
    with pytest.raises(supply.FetchError, match="SHA-256"):
        supply.fetch(entry(BODY, keys.fingerprint["a"]), row(keys), today=TODAY)
    assert kept() == {}


def test_a_plain_http_url_is_refused(keys, https):
    plain = TARBALL.replace("https://", "http://")
    serve(https, BODY, keys.sign("a", BODY), url=plain)
    with pytest.raises(supply.FetchError, match="https://"):
        supply.fetch(entry(BODY, keys.fingerprint["a"], url=plain), row(keys), today=TODAY)
    with pytest.raises(supply.FetchError, match="https://"):
        supply.fetch(entry(BODY, keys.fingerprint["a"], signature=SIGNATURE.replace("https://", "http://")), row(keys),
                     today=TODAY)
    assert https.seen == [] and kept() == {}


def test_a_host_the_trust_row_does_not_name_is_refused(keys, https):
    mirror = TARBALL.replace("nmap.org", "mirror.example.com")
    serve(https, BODY, keys.sign("a", BODY), url=mirror)
    with pytest.raises(supply.FetchError, match="mirror.example.com is not one of the hosts"):
        supply.fetch(entry(BODY, keys.fingerprint["a"], url=mirror), row(keys), today=TODAY)
    assert https.seen == [] and kept() == {}


@pytest.mark.parametrize("location", ["https://mirror.example.com/dist/nmap-7.993.tar.bz2",
                                      "http://nmap.org/dist/nmap-7.993.tar.bz2",
                                      "https://nmap.org:8443/dist/nmap-7.993.tar.bz2",
                                      "https://user:@nmap.org/dist/nmap-7.993.tar.bz2"])
def test_a_redirect_to_a_host_the_trust_row_does_not_name_is_refused(keys, https, location):
    serve(https, BODY, keys.sign("a", BODY))
    https.routes[TARBALL] = (302, {"Location": location}, b"")
    https.routes[location] = (200, {}, BODY)
    with pytest.raises(supply.FetchError, match="redirect"):
        supply.fetch(entry(BODY, keys.fingerprint["a"]), row(keys), today=TODAY)
    assert location not in https.seen and kept() == {}


def test_a_redirect_within_the_rows_hosts_is_followed(keys, https):
    moved = "https://nmap.org/dist-old/nmap-7.993.tar.bz2"
    serve(https, BODY, keys.sign("a", BODY))
    https.routes[TARBALL] = (301, {"Location": moved}, b"")
    https.routes[moved] = (200, {}, BODY)
    assert supply.fetch(entry(BODY, keys.fingerprint["a"]), row(keys), today=TODAY) == {
        "nmap-7.993.tar.bz2": supply.artifact_path(sha256(BODY))}
    assert https.seen == [SIGNATURE, TARBALL, moved]


def test_an_artifact_over_the_size_cap_is_refused_before_it_is_kept(keys, https, monkeypatch):
    sig = keys.sign("a", BODY)
    # Over the size the lock names.
    serve(https, BODY, sig)
    with pytest.raises(supply.FetchError, match="size"):
        supply.fetch(entry(BODY, keys.fingerprint["a"], size=len(BODY) - 1), row(keys), today=TODAY)
    assert kept() == {}
    # The lock names no size and the body runs past the fetch's own cap, with no length announced.
    monkeypatch.setattr(supply, "MAX_ARTIFACT", len(BODY) - 1)
    https.routes[TARBALL] = (200, {}, BODY)
    with pytest.raises(supply.FetchError, match="size cap"):
        supply.fetch(entry(BODY, keys.fingerprint["a"]), row(keys), today=TODAY)
    assert kept() == {}
    # An announced length over the cap is refused before the body is read.
    https.routes[TARBALL] = (200, {"Content-Length": str(len(BODY))}, BODY)
    before = list(https.read)
    with pytest.raises(supply.FetchError, match="size cap"):
        supply.fetch(entry(BODY, keys.fingerprint["a"]), row(keys), today=TODAY)
    assert TARBALL not in https.read[len(before):] and kept() == {}
    # A signature file over its own cap.
    monkeypatch.setattr(supply, "MAX_ARTIFACT", len(BODY))
    monkeypatch.setattr(supply, "MAX_SIGNATURE", len(sig) - 1)
    with pytest.raises(supply.FetchError, match="size cap"):
        supply.fetch(entry(BODY, keys.fingerprint["a"]), row(keys), today=TODAY)
    assert kept() == {}


def test_an_artifact_younger_than_the_rows_cooldown_is_refused(keys, https):
    serve(https, BODY, keys.sign("a", BODY))
    for released in ("2026-11-02", "2026-11-03", "2026-12-01"):
        with pytest.raises(supply.FetchError, match="cooldown"):
            supply.fetch(entry(BODY, keys.fingerprint["a"], released=released), row(keys), today=TODAY)
    assert https.seen == [] and kept() == {}
    # Two whole days after the release, the row's cooldown has passed.
    assert supply.fetch(entry(BODY, keys.fingerprint["a"], released="2026-11-01"), row(keys), today=TODAY)


def test_a_missing_gpgv_refuses_naming_knight_doctor(keys, https, monkeypatch, tmp_path):
    serve(https, BODY, keys.sign("a", BODY))
    # gpgv is on PATH, and at none of the fixed places the fetch looks.
    assert shutil.which("gpgv") is not None
    monkeypatch.setattr(supply, "GPGV_PATHS", (str(tmp_path / "bin" / "gpgv"),), raising=False)
    with pytest.raises(supply.FetchError, match="knight doctor"):
        supply.fetch(entry(BODY, keys.fingerprint["a"]), row(keys), today=TODAY)
    assert https.seen == [] and kept() == {}


def _program(path: Path, mode: int = 0o755) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\nexit 0\n")
    path.chmod(mode)
    return path


def test_gpgv_runs_from_a_fixed_path_and_never_from_path(tmp_path, monkeypatch):
    # A gpgv put first on PATH that says every signature is good is never run: Knight looks only
    # at GPGV_PATHS, in order, and takes the first executable file there.
    nmap = {r.tool: r for r in supply.trust_rows(REPO)}["nmap"]
    assert nmap.identity == PINNED
    artifact = tmp_path / "nmap.tar.bz2"
    artifact.write_bytes(BODY)
    _program(tmp_path / "path" / "gpgv")
    monkeypatch.setenv("PATH", str(tmp_path / "path"))
    not_executable = _program(tmp_path / "first" / "gpgv", 0o644)
    fixed = _program(tmp_path / "fixed" / "gpgv")
    ran = []

    def run(argv, **kw):
        ran.append(argv[0])
        return subprocess.CompletedProcess(argv, 0, GOOD.encode(), b"")

    monkeypatch.setattr(supply.subprocess, "run", run)
    monkeypatch.setattr(supply, "GPGV_PATHS", (str(tmp_path / "missing" / "gpgv"), str(not_executable), str(fixed)),
                        raising=False)
    supply.verify_openpgp(b"a signature", artifact, nmap)
    assert ran == [str(fixed)]
    # With nothing at the fixed places, the gpgv on PATH is not a stand-in: the check refuses and runs nothing.
    monkeypatch.setattr(supply, "GPGV_PATHS", (str(tmp_path / "missing" / "gpgv"), str(not_executable)), raising=False)
    with pytest.raises(supply.VerifyError, match="gpgv is not installed at any of"):
        supply.verify_openpgp(b"a signature", artifact, nmap)
    assert ran == [str(fixed)]


def test_a_failed_fetch_leaves_earlier_artifacts_untouched(keys, https):
    serve(https, BODY, keys.sign("a", BODY))
    [path] = supply.fetch(entry(BODY, keys.fingerprint["a"]), row(keys), today=TODAY).values()
    before = os.stat(path)
    newer = BODY + b"7.994\n"
    serve(https, newer, keys.sign("b", newer))
    with pytest.raises(supply.FetchError):
        supply.fetch(entry(newer, keys.fingerprint["a"]), row(keys), today=TODAY)
    # A refused fetch of the very bytes kept earlier leaves the kept file alone too.
    serve(https, BODY, keys.sign("b", BODY))
    with pytest.raises(supply.FetchError):
        supply.fetch(entry(BODY, keys.fingerprint["a"]), row(keys), today=TODAY)
    after = os.stat(path)
    assert kept() == {sha256(BODY): BODY}
    assert (after.st_ino, after.st_mtime_ns, after.st_mode) == (before.st_ino, before.st_mtime_ns, before.st_mode)


def test_a_runtime_without_tls_1_3_refuses_the_fetch_as_a_fetch_error(keys, https, monkeypatch):
    # Failed before: the ValueError of a TLS library without TLS 1.3 left supply as a traceback,
    # since the fetch catches TrustError alone. trust.py turns it into TrustError, and the fetch into FetchError.
    import types

    from test_trust import _NoTls13

    monkeypatch.setattr(trust, "ssl", types.SimpleNamespace(**{**vars(ssl), "SSLContext": _NoTls13}))
    serve(https, BODY, keys.sign("a", BODY))
    with pytest.raises(supply.FetchError, match="TLS 1.3"):
        supply.fetch(entry(BODY, keys.fingerprint["a"]), row(keys), today=TODAY)
    assert kept() == {}


def test_the_fetch_uses_the_pinned_certificate_bundle(keys, https, monkeypatch):
    # Failed before: the release fetch took TLS 1.2 or later. Knight
    # chooses its release hosts (the trust rows pin them), so the fetch takes the TLS 1.3 context.
    calls = []
    real = trust.chosen_context

    def spy(*args, **kwargs):
        calls.append((args, kwargs))
        return real(*args, **kwargs)

    monkeypatch.setattr(trust, "chosen_context", spy)
    monkeypatch.setattr(trust, "context", lambda *a, **k: pytest.fail("the release fetch took the 1.2 context"))
    monkeypatch.setattr(ssl, "create_default_context", lambda *a, **k: pytest.fail("the default trust store was used"))
    monkeypatch.setattr(ssl, "_create_default_https_context", lambda *a, **k: pytest.fail("the default trust store "
                                                                                          "was used"))
    serve(https, BODY, keys.sign("a", BODY))
    supply.fetch(entry(BODY, keys.fingerprint["a"]), row(keys), today=TODAY)
    assert calls == [((), {})]
    [context] = set(https.contexts)
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
    assert context.minimum_version == ssl.TLSVersion.TLSv1_3
    pinned = trust.PEM.findall(trust.verified(trust.CA_BUNDLE))
    assert len(context.get_ca_certs()) == len(pinned) > 100


def test_the_fetch_leaves_no_thread_behind(keys, https):
    serve(https, BODY, keys.sign("a", BODY))
    threads = threading.active_count()
    supply.fetch(entry(BODY, keys.fingerprint["a"]), row(keys), today=TODAY)
    assert threading.active_count() == threads


def test_a_lock_naming_another_signer_or_tool_than_the_row_refuses(keys, https):
    serve(https, BODY, keys.sign("a", BODY))
    with pytest.raises(supply.FetchError, match="signer"):
        supply.fetch(entry(BODY, keys.fingerprint["b"]), row(keys), today=TODAY)
    other = entry(BODY, keys.fingerprint["a"])
    other["tool"] = "naabu"
    with pytest.raises(supply.FetchError, match="naabu"):
        supply.fetch(other, row(keys), today=TODAY)
    assert https.seen == [] and kept() == {}


def test_an_openpgp_lock_names_the_one_file_its_signature_signs(keys, https):
    two = entry(BODY, keys.fingerprint["a"])
    two["artifacts"].append({**two["artifacts"][0], "name": "nmap-extra.tar.bz2",
                             "url": "https://nmap.org/dist/nmap-extra.tar.bz2"})
    with pytest.raises(supply.FetchError, match="one artifact"):
        supply.fetch(two, row(keys), today=TODAY)
    assert https.seen == []


# --- rows Knight cannot verify yet ---------------------------------------------------------------------------------


def test_a_row_with_no_identity_refuses_to_fetch(https):
    # Spike P3 has not confirmed what these upstreams sign, so their rows pin no identity and nothing is fetched.
    rows = {r.tool: r for r in supply.trust_rows(REPO)}
    for tool, lock in (("zap", supply.read_lock("zap", REPO)), ("scrapling", supply.read_lock("crawler", REPO)),
                       ("playwright", supply.read_lock("browser", REPO))):
        assert rows[tool].identity == ""
        with pytest.raises(supply.FetchError, match="pins no identity"):
            supply.fetch(lock, rows[tool], today=TODAY)
    assert https.seen == [] and kept() == {}


def test_a_sigstore_row_refuses_to_fetch_until_a_verifier_is_approved(https):
    sigstore = supply.TrustRow(tool="nmap", kind="sigstore", identity="releases@example.com https://issuer.example.com",
                               key_file="", file_sha256="", key=b"", hosts=("nmap.org",), second_source=("x",),
                               cooldown_days=2)
    lock = entry(BODY, sigstore.identity, signature="")
    lock["signer"]["kind"] = "sigstore"
    with pytest.raises(supply.FetchError, match="no verifier"):
        supply.fetch(lock, sigstore, today=TODAY)
    assert https.seen == []


def test_naabu_fetches_nothing_on_the_host(https):
    # The module comes through the pinned Go builder, which checks it against go.sum, whose h1: line the lock names.
    naabu = {r.tool: r for r in supply.trust_rows(REPO)}["naabu"]
    lock = supply.read_lock("naabu", REPO)
    # The first day the row's cooldown lets the locked version through, so the test holds for whichever version is locked.
    today = datetime.date.fromisoformat(lock["released"]) + datetime.timedelta(days=naabu.cooldown_days)
    assert supply.fetch(lock, naabu, today=today) == {}
    assert https.seen == [] and kept() == {}


# --- what gpgv reports ---------------------------------------------------------------------------------------------

PINNED = "436D66AB9A798425FDA0E3F801AF9F036B9355D0"
GOOD = (f"[GNUPG:] NEWSIG\n[GNUPG:] GOODSIG 01AF9F036B9355D0 Nmap Project Signing Key\n"
        f"[GNUPG:] VALIDSIG {PINNED} 2026-10-23 1792700000 0 4 0 17 8 00 {PINNED}\n")


def test_only_a_good_signature_from_the_pinned_primary_key_passes():
    assert supply._signature_problem(GOOD, 0, PINNED) is None
    other = "A" * 40
    cases = {
        "a failing exit": (GOOD, 1),
        "another primary key": (GOOD.replace(f"00 {PINNED}", f"00 {other}"), 0),
        "an expired key": (GOOD.replace("GOODSIG", "EXPKEYSIG"), 0),
        "an expired key beside a good one": (GOOD + "[GNUPG:] EXPKEYSIG 01AF9F036B9355D0 x\n", 0),
        "a revoked key": (GOOD + "[GNUPG:] REVKEYSIG 01AF9F036B9355D0 x\n", 0),
        "an expired signature": (GOOD + "[GNUPG:] EXPSIG 01AF9F036B9355D0 x\n", 0),
        "a bad signature": ("[GNUPG:] NEWSIG\n[GNUPG:] BADSIG 01AF9F036B9355D0 x\n", 1),
        "no public key": ("[GNUPG:] NEWSIG\n[GNUPG:] ERRSIG 1 22 10 00 1 9 x\n[GNUPG:] NO_PUBKEY 1\n", 2),
        "no VALIDSIG": ("[GNUPG:] NEWSIG\n[GNUPG:] GOODSIG 01AF9F036B9355D0 x\n", 0),
        "nothing": ("", 0),
        "a second signature that is not good": (GOOD + "[GNUPG:] NEWSIG\n", 0),
        # Signed data inside the signature file, which may be what verified.
        "signed data in the signature file": (GOOD + "[GNUPG:] PLAINTEXT 62 1792700000 \n", 0),
    }
    for case, (status, code) in cases.items():
        assert supply._signature_problem(status, code, PINNED), case


def test_the_pinned_nmap_key_becomes_the_keyring_gpgv_reads():
    # gpgv reads binary keyrings only. The SHA-256 is of `gpg --dearmor` over the same file, recorded 2026-11-03.
    nmap = {r.tool: r for r in supply.trust_rows(REPO)}["nmap"]
    assert sha256(supply._keyring(nmap.key)) == "f29e03f7262f506d4bd2be36441f6ea2ed1490bca374caf0cd78083865ea7e7c"
    with pytest.raises(supply.FetchError, match="armored"):
        supply._keyring(b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nnot base64!\n-----END PGP PUBLIC KEY BLOCK-----\n")


# --- The release fetch records what each host's link agreed --------------


def test_the_release_fetch_records_what_each_hosts_link_agreed(tmp_path, monkeypatch):
    # Failing before R3: the fetch kept nothing of the link. The opener's HTTPS handler keeps, for each host it
    # reached, what that host's handshake agreed, in tlsfacts' words. A classical group or key is recorded, never
    # refused; the TLS 1.3 floor of a host Knight chooses stays as it was.
    import datetime
    import http.server
    import threading
    import types

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    from knight import tlsfacts

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(3)
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    (tmp_path / "c.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "k.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                       serialization.NoEncryption()))

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

    httpd = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(tmp_path / "c.pem", tmp_path / "k.pem")
    httpd.socket = server.wrap_socket(httpd.socket, server_side=True)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    # This test alone dials a server, on 127.0.0.1: the module's guard is lifted for it, through its own monkeypatch.
    monkeypatch.setattr(socket, "create_connection", _LOOPBACK[0])
    monkeypatch.setattr(socket, "getaddrinfo", _LOOPBACK[1])
    monkeypatch.setattr(socket.socket, "connect", _LOOPBACK[2])
    try:
        opener = supply._opener(types.SimpleNamespace(tool="nmap", hosts=("localhost",)),
                                trust.chosen_context(cafile=tmp_path / "c.pem"))
        assert supply._links(opener) == ()
        url = f"https://localhost:{httpd.server_address[1]}/release.tar"
        assert supply._download_bytes(opener, url, 100, "nmap's release") == b"ok"
        assert supply._download_bytes(opener, url, 100, "nmap's release") == b"ok"
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(10)
    # The handler kept one agreement for the host, though it was asked twice; `localhost` is no host name a manifest
    # row holds, so _links drops it, and the real-host tests below follow a link to the manifest.
    raw = next(h.links for h in opener.handlers if hasattr(h, "links"))
    (agreed,) = raw["localhost"]
    assert list(raw) == ["localhost"] and agreed["version"] == "tls1.3" and agreed["key"] == "ecdsa"
    assert tlsfacts.valid(agreed) and supply._links(opener) == ()


def test_fetch_hands_back_the_links_its_opener_kept(keys, https):
    # Failing before R3. What fetch returns is still the kept artifacts by name; its links are what the opener's
    # handler kept, none from a stand-in handler that keeps none.
    serve(https, BODY, keys.sign("a", BODY))
    got = supply.fetch(entry(BODY, keys.fingerprint["a"]), row(keys), today=TODAY)
    assert got == {"nmap-7.993.tar.bz2": supply.artifact_path(sha256(BODY))}
    assert isinstance(got, supply.Fetched) and got.links == ()


# --- The real tracked handler, its redirects and its refusals ---------------------------------------


class ReleaseHosts:
    """A TLS server on 127.0.0.1 that answers as each of `names` on port 443: socket.create_connection to one of those
    names (in any case) and port 443 reaches it, as does a look-up of the name, and any other address fails the test. Its certificate names them all
    and is issued by an authority of the test's own, which trust.chosen_context trusts (with `trusted`) in place of
    the pinned bundle. `routes` maps a path to (status, headers, body)."""

    def __init__(self, folder, monkeypatch, names, routes, *, maximum=None, trusted=True):
        import datetime as dt
        import http.server
        import threading

        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID

        def issue(subject, key, issuer=None, issuer_key=None, sans=(), ca=False):
            now = dt.datetime.now(dt.UTC)
            name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)])
            builder = (x509.CertificateBuilder().subject_name(name).issuer_name(issuer or name)
                       .public_key(key.public_key()).serial_number(x509.random_serial_number())
                       .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=1))
                       .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
            if sans:
                builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in sans]), critical=False)
            return builder.sign(issuer_key or key, hashes.SHA256())

        pem = serialization.Encoding.PEM
        self.names = {n.lower() for n in names}
        authority_key, stranger_key, leaf_key = (ec.generate_private_key(ec.SECP256R1()) for _ in range(3))
        authority = issue("release test authority", authority_key, ca=True)
        stranger = issue("another authority", stranger_key, ca=True)
        leaf = issue(sorted(self.names)[0], leaf_key, authority.subject, authority_key, sans=sorted(self.names))
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "ca.pem").write_bytes(authority.public_bytes(pem))
        (folder / "stranger.pem").write_bytes(stranger.public_bytes(pem))
        (folder / "leaf.pem").write_bytes(leaf.public_bytes(pem))
        (folder / "leaf.key").write_bytes(leaf_key.private_bytes(pem, serialization.PrivateFormat.PKCS8,
                                                                 serialization.NoEncryption()))
        self.asked: list[tuple[str, str]] = []
        asked = self.asked

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                asked.append((self.headers.get("Host", ""), self.path))
                if callable(route := routes.get(self.path)):
                    # A route that writes to the connection itself, and as slowly as it likes.
                    route(self.wfile)
                    return
                status, headers, body = route or (404, {}, b"")
                self.send_response(status)
                for key, value in {"Content-Length": str(len(body)), **headers}.items():
                    self.send_header(key, value)
                self.end_headers()
                self.wfile.write(body)

        self.httpd = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        if maximum is not None:
            server.maximum_version = maximum
        server.load_cert_chain(folder / "leaf.pem", folder / "leaf.key")
        self.httpd.socket = server.wrap_socket(self.httpd.socket, server_side=True)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        port = self.httpd.server_address[1]
        real_chosen = trust.chosen_context
        trusted_file = folder / ("ca.pem" if trusted else "stranger.pem")
        monkeypatch.setattr(trust, "chosen_context", lambda cafile=None: real_chosen(cafile=trusted_file))

        def connect(address, *args, **kwargs):
            host, at = address
            if at == 443 and str(host).lower() in self.names:
                return _LOOPBACK[0](("127.0.0.1", port), *args, **kwargs)
            raise AssertionError(f"a test reached for {host}:{at}")

        def resolve(host, at, *args, **kwargs):
            if at == 443 and str(host).lower() in self.names:
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]
            if host != "127.0.0.1":
                raise AssertionError(f"a test looked up {host}:{at}")
            return _LOOPBACK[1](host, at, *args, **kwargs)

        monkeypatch.setattr(socket, "create_connection", connect)
        monkeypatch.setattr(socket, "getaddrinfo", resolve)
        monkeypatch.setattr(socket.socket, "connect", _LOOPBACK[2])

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(10)


def _route(body: bytes, status: int = 200, **headers):
    return (status, headers, body)


def _asked_again_of(keys, tmp_path, monkeypatch, routes) -> tuple[str, float, list[tuple[str, str]]]:
    """What the look at a refused file says of the servers `routes` stands for, how long it took, and what it asked."""
    hosts = ReleaseHosts(tmp_path / "tls", monkeypatch, ("nmap.org", "objects.nmap.org"), routes)
    began = time.monotonic()
    try:
        said = supply._asked_again(f"digest mismatch sha256:{'1' * 64}: sha256:{sha256(BODY)}", entry(BODY, keys.fingerprint["a"]), row(keys, hosts=("nmap.org", "objects.nmap.org")))
        return said, time.monotonic() - began, hosts.asked
    finally:
        hosts.close()


def _drips(first: bytes):
    """A route that sends `first` and then a byte every twentieth of a second, for ten seconds or until the caller has gone."""
    def write(out) -> None:
        with contextlib.suppress(OSError):
            for part in (first, *[b"x"] * 200):
                out.write(part)
                out.flush()
                time.sleep(0.05)
    return write


@pytest.mark.parametrize("first", [b"HTTP/1.1 200 OK\r\nX-Slow: ", b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n"], ids=["the-head", "the-body"])
@pytest.mark.parametrize("sent_on", [False, True], ids=["at-once", "after-a-redirect"])
def test_a_server_that_drips_holds_the_look_at_a_refused_file_no_longer_than_it_may_take(keys, tmp_path, monkeypatch, first, sent_on):
    """Each byte comes well inside a read's own timeout, so only an end for the whole look stops it, and supply starts no thread or timer to do so."""
    monkeypatch.setattr(supply, "LOOK_SECONDS", 1)
    slow, at = _drips(first), "/dist/nmap-7.993.tar.bz2"
    said, took, asked = _asked_again_of(keys, tmp_path, monkeypatch, {at: _route(b"", 302, Location="https://objects.nmap.org/real"), "/real": slow} if sent_on else {at: slow})
    assert said.startswith(". Asked once more, to see what it sends: ") and said.endswith("no whole answer in the time this look may take"), said
    assert took < 5 and len(asked) == 1 + sent_on


class _Clock:
    """A made-up name of `addresses` addresses, none of which answers, and the time that passes at them. A look-up takes `lookup` seconds, a
    connect the whole of its timeout, or `connects` seconds when it is taken. `timeouts` holds what each connect was given."""

    def __init__(self, monkeypatch, *, addresses, lookup=0.0, connects=None):
        self.now, self.timeouts, self.looked, self.closed, self.made = 100.0, [], 0, 0, None
        clock = self

        class Sock:
            def __init__(self, *_kind):
                self.timeout = None

            def settimeout(self, seconds):
                self.timeout = seconds

            def connect(self, address):
                clock.timeouts.append(self.timeout)
                if connects is None:
                    clock.now += self.timeout
                    raise TimeoutError("timed out")
                clock.now += connects
                clock.made = self

            def close(self):
                clock.closed += 1

        def resolve(host, port, **kwargs):
            clock.looked += 1
            clock.now += lookup
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (f"192.0.2.{n + 1}", port)) for n in range(addresses)]

        monkeypatch.setattr(supply, "time", types.SimpleNamespace(monotonic=lambda: self.now))
        monkeypatch.setattr(supply, "socket", types.SimpleNamespace(socket=Sock, getaddrinfo=resolve, SOCK_STREAM=socket.SOCK_STREAM))


def test_every_address_of_a_name_shares_the_time_the_look_has_left(monkeypatch):
    """socket.create_connection gives each address of a name the whole timeout, so a name of many silent ones held the look many times over."""
    clock = _Clock(monkeypatch, addresses=20)
    with pytest.raises(TimeoutError, match="no whole answer in the time this look may take"):
        supply._reached(("nmap.org", 443), 60, None, until=110.0)
    assert clock.timeouts == [10.0] and clock.now == 110.0 and clock.closed == 1


def test_a_connection_leaves_its_handshake_only_what_is_left(monkeypatch):
    clock = _Clock(monkeypatch, addresses=1, connects=7.0)
    assert supply._reached(("nmap.org", 443), 60, None, until=110.0) is clock.made
    assert clock.timeouts == [10.0] and clock.made.timeout == 3.0 and clock.closed == 0


def test_a_look_up_that_took_the_time_is_followed_by_no_connection_and_no_other_look_up(monkeypatch):
    clock = _Clock(monkeypatch, addresses=2, lookup=30.0)
    for _ in range(2):
        with pytest.raises(TimeoutError, match="no whole answer in the time this look may take"):
            supply._reached(("nmap.org", 443), 60, None, until=110.0)
    assert clock.looked == 1 and clock.timeouts == []


def test_an_address_that_refuses_is_followed_by_the_next_and_the_last_refusal_is_the_one_told(monkeypatch):
    clock = _Clock(monkeypatch, addresses=3)
    refusals = iter([ConnectionRefusedError("the first"), ConnectionRefusedError("the second"), None])
    plain = supply.socket.socket.connect

    def connect(sock, address):
        if (refusal := next(refusals)) is not None:
            raise refusal
        plain(sock, address)

    monkeypatch.setattr(supply.socket.socket, "connect", connect)
    with pytest.raises(TimeoutError, match="no whole answer"):
        supply._reached(("nmap.org", 443), 60, None, until=110.0)
    assert clock.closed == 3
    refusals = iter([ConnectionRefusedError("the first"), ConnectionRefusedError("the second"), ConnectionRefusedError("the last")])
    clock.now = 100.0
    with pytest.raises(ConnectionRefusedError, match="the last"):
        supply._reached(("nmap.org", 443), 60, None, until=110.0)


def test_only_the_look_dials_by_the_time_left_and_a_fetch_dials_as_before(keys, tmp_path, monkeypatch):
    dialled = []
    plain = supply._reached
    monkeypatch.setattr(supply, "_reached", lambda where, *rest, until: dialled.append(where) or plain(where, *rest, until=until))
    routes = {"/dist/sigs/nmap-7.993.tar.bz2.asc": _route(keys.sign("a", BODY)), "/dist/nmap-7.993.tar.bz2": _route(BODY)}
    with monkeypatch.context() as alone:
        hosts = ReleaseHosts(tmp_path / "fetch", alone, ("nmap.org",), routes)
        try:
            supply.fetch(entry(BODY, keys.fingerprint["a"]), row(keys), today=TODAY)
        finally:
            hosts.close()
    assert dialled == [] and len(hosts.asked) == 2
    said, _took, asked = _asked_again_of(keys, tmp_path, monkeypatch, {"/dist/nmap-7.993.tar.bz2": _route(BODY)})
    assert dialled == [("nmap.org", 443)] and len(asked) == 1 and "sent the pinned file" in said


def test_the_look_through_the_real_handler_says_only_the_host_of_an_address_it_was_sent_on_to(keys, tmp_path, monkeypatch):
    at = "/dist/nmap-7.993.tar.bz2"
    with monkeypatch.context() as alone:
        said, _took, asked = _asked_again_of(keys, tmp_path, alone, {at: _route(b"", 302, Location="https://cdn.example.test/made-up-key/file#made-up")})
    assert "answered 302 with a redirect to https://cdn.example.test/..., and cdn.example.test is not one of the hosts" in said and TARBALL in said
    assert "made-up" not in said and len(asked) == 1
    # urllib refuses a scheme it does not know with an error whose words hold the whole address.
    said, _took, asked = _asked_again_of(keys, tmp_path / "scheme", monkeypatch, {at: _route(b"", 302, Location="made-up:key and more")})
    assert said == f". Asked once more, to see what it sends: {TARBALL} answered 302" and len(asked) == 1


def test_the_look_through_the_real_handler_tells_a_file_that_comes_in_time(keys, tmp_path, monkeypatch):
    said, _took, asked = _asked_again_of(keys, tmp_path, monkeypatch, {"/dist/nmap-7.993.tar.bz2": _route(BODY)})
    assert f"https://nmap.org/dist/nmap-7.993.tar.bz2 sent the pinned file, {len(BODY)} bytes that begin with" in said and len(asked) == 1


def test_the_fetch_through_the_real_handler_records_each_host_of_each_hop_in_lower_case(keys, tmp_path, monkeypatch):
    # The real tracked handler with _Redirects. The artifact redirects to another of the row's hosts,
    # spelled in mixed case; both hosts are recorded, each as the lower-case name the row holds.
    routes = {"/dist/sigs/nmap-7.993.tar.bz2.asc": _route(keys.sign("a", BODY)),
              "/dist/nmap-7.993.tar.bz2": _route(b"", 302, Location="https://Objects.Nmap.ORG/real.tar.bz2"),
              "/real.tar.bz2": _route(BODY)}
    hosts = ReleaseHosts(tmp_path / "tls", monkeypatch, ("nmap.org", "objects.nmap.org"), routes)
    try:
        got = supply.fetch(entry(BODY, keys.fingerprint["a"]), row(keys, hosts=("nmap.org", "objects.nmap.org")), today=TODAY)
    finally:
        hosts.close()
    assert got == {"nmap-7.993.tar.bz2": supply.artifact_path(sha256(BODY))}
    assert [link["host"] for link in got.links] == ["nmap.org", "objects.nmap.org"]
    for link in got.links:
        assert link["tls"]["version"] == "tls1.3" and link["tls"]["key"] == "ecdsa"
    assert [path for _, path in hosts.asked] == ["/dist/sigs/nmap-7.993.tar.bz2.asc", "/dist/nmap-7.993.tar.bz2",
                                                 "/real.tar.bz2"]


@pytest.mark.parametrize("case", ["off-row redirect", "untrusted certificate", "TLS 1.2 host"])
def test_the_fetch_through_the_real_handler_still_refuses(keys, tmp_path, monkeypatch, case):
    # Recording changes no refusal. A redirect off the row's hosts, a certificate the trust does not hold,
    # and a host that speaks TLS 1.2 alone (a host Knight chooses needs TLS 1.3) each refuse, and nothing is kept.
    routes = {"/dist/sigs/nmap-7.993.tar.bz2.asc": _route(keys.sign("a", BODY)),
              "/dist/nmap-7.993.tar.bz2": (_route(b"", 302, Location="https://elsewhere.example.org/x")
                                           if case == "off-row redirect" else _route(BODY))}
    hosts = ReleaseHosts(tmp_path / "tls", monkeypatch, ("nmap.org",), routes,
                         maximum=ssl.TLSVersion.TLSv1_2 if case == "TLS 1.2 host" else None,
                         trusted=case != "untrusted certificate")
    try:
        with pytest.raises(supply.FetchError):
            supply.fetch(entry(BODY, keys.fingerprint["a"]), row(keys), today=TODAY)
    finally:
        hosts.close()
    assert kept() == {}
    if case == "off-row redirect":
        assert [path for _, path in hosts.asked] == ["/dist/sigs/nmap-7.993.tar.bz2.asc", "/dist/nmap-7.993.tar.bz2"]
    else:
        assert hosts.asked == []


class _Kept:
    def __init__(self, links):
        self.links = links


def test_links_keeps_each_distinct_agreement_per_host_and_drops_what_is_not_in_the_words():
    # Distinct records per host, not the last one; at most MAX_LINKS in all; an entry whose host is no
    # host name or whose record is outside the words is dropped, never raised, so a record problem cannot fail an
    # install.
    a = {"version": "tls1.3", "group": "unknown", "key": "ecdsa"}
    b = {"version": "tls1.3", "group": "hybrid", "key": "ecdsa", "group_name": "X25519MLKEM768"}
    bad = {"version": "tls9", "group": "unknown", "key": "ecdsa"}
    opener = types.SimpleNamespace(handlers=[_Kept({"nmap.org": [a, b], "objects.nmap.org": [a, bad],
                                                    "Not A Host": [a]})])
    assert supply._links(opener) == ({"host": "nmap.org", "tls": a}, {"host": "nmap.org", "tls": b},
                                     {"host": "objects.nmap.org", "tls": a})
    many = types.SimpleNamespace(handlers=[_Kept({f"h{n}.nmap.org": [a, b] for n in range(9)})])
    assert len(supply._links(many)) == supply.MAX_LINKS


# --- An upstream that signs one list of its release's hashes, as Wireshark does ---------------------------
# Each test below failed before: `openpgp_list` was no kind, so a tool whose upstream signs a list had no signer Knight
# could pin and could install only by joining NO_IDENTITY_EXEMPT.
SHARK_TARBALL = "https://www.wireshark.org/download/src/all-versions/wireshark-5.0.1.tar.xz"
SHARK_LIST = "https://www.wireshark.org/download/src/all-versions/SIGNATURES-5.0.1.txt"
SHARK_NAME = "wireshark-5.0.1.tar.xz"


def test_a_signed_list_tool_no_one_agreed_to_is_not_fetched(keys, https, monkeypatch):
    # Failed before: the list was good, so the file was fetched and kept though nobody had agreed to it.
    monkeypatch.setattr(supply, "SIGNED_LIST_AGREED", frozenset({"another"}))
    serve_list(https, BODY, clearsign(keys, "a", hash_list((SHARK_NAME, BODY))))
    with pytest.raises(supply.FetchError, match="tshark: the maintainer has not agreed yet .* so Knight fetches nothing for it"):
        supply.fetch(shark_entry(BODY, keys.fingerprint["a"]), shark_row(keys), today=TODAY)
    assert kept() == {} and https.seen == []


def shark_row(keys: Keys, pinned: str = "a", **change) -> supply.TrustRow:
    return row(keys, pinned, **{"tool": "tshark", "kind": "openpgp_list", "key_file": "keys/wireshark.asc", "hosts": ("www.wireshark.org",), **change})


def shark_entry(body: bytes, identity: str, **change) -> dict:
    made = entry(body, identity, url=SHARK_TARBALL, signature=SHARK_LIST)
    return {**made, "folder": "tshark", "tool": "tshark", "version": "5.0.1", "signer": {"identity": identity, "kind": "openpgp_list"}, **change}


def hash_list(*rows: tuple[str, bytes]) -> bytes:
    """The upstream's list: each file's size, SHA-256 and SHA-1, and words on how to check them."""
    text = "".join(f"{name}: {len(body)} bytes\nSHA256({name})={sha256(body)}\nSHA1({name})={hashlib.sha1(body).hexdigest()}\n\n" for name, body in rows)
    return (text + "You can validate these hashes using the following commands (among others):\n").encode()


def clearsign(keys: Keys, name: str, data: bytes) -> bytes:
    return keys.gpg(name, "--clear-sign", "--output", "-", data=data)


def serve_list(https, body: bytes, signed: bytes) -> None:
    serve(https, body, signed, SHARK_TARBALL, SHARK_LIST)


def test_a_file_the_signed_list_names_by_its_hash_is_kept_owner_only(keys, https):
    serve_list(https, BODY, clearsign(keys, "a", hash_list((SHARK_NAME, BODY), ("Wireshark-5.0.1-x64.exe", b"another file"))))
    got = supply.fetch(shark_entry(BODY, keys.fingerprint["a"]), shark_row(keys), today=TODAY)
    assert got == {SHARK_NAME: supply.artifact_path(sha256(BODY))} and kept() == {sha256(BODY): BODY}
    assert stat.S_IMODE(got[SHARK_NAME].stat().st_mode) == 0o600


def test_a_list_that_does_not_vouch_for_the_locks_hash_keeps_nothing_and_fetches_no_file(keys, https):
    signed = clearsign(keys, "a", hash_list((SHARK_NAME, BODY)))
    unsigned_line = f"SHA256({SHARK_NAME})={sha256(BODY)}\n".encode()
    empty = clearsign(keys, "a", hash_list())
    cases = {
        "a line changed after it was signed": (signed.replace(sha256(BODY).encode(), b"0" * 64), "does not verify against the pinned key"),
        "another key's list": (clearsign(keys, "b", hash_list((SHARK_NAME, BODY))), "does not verify against the pinned key"),
        "another file's list": (clearsign(keys, "a", hash_list(("wireshark-5.0.0.tar.xz", BODY))), "names the SHA-256 of wireshark-5.0.1.tar.xz 0 times"),
        "two lines for the file": (clearsign(keys, "a", hash_list((SHARK_NAME, BODY), (SHARK_NAME, b"other"))), "2 times"),
        "another hash for the file": (clearsign(keys, "a", hash_list((SHARK_NAME, b"other"))), "names another SHA-256 for"),
        # The line stands outside the signed text, where a reader of the raw file would find it.
        "a line after the armor": (empty + unsigned_line, "names the SHA-256 of wireshark-5.0.1.tar.xz 0 times"),
        "a line before the armor": (unsigned_line + empty, "is not an OpenPGP cleartext signed message"),
        "two signed messages": (empty + signed, "does not verify against the pinned key .*: gpgv exited 2"),
        "a detached signature": (keys.sign("a", BODY), "is not an OpenPGP cleartext signed message"),
        "a binary signed message": (keys.gpg("a", "--sign", "--output", "-", data=hash_list((SHARK_NAME, BODY))), "is not an OpenPGP cleartext signed message"),
        "nothing": (b"", "is not an OpenPGP cleartext signed message"),
    }
    for case, (served, why) in cases.items():
        serve_list(https, BODY, served)
        with pytest.raises(supply.VerifyError, match=why):
            supply.fetch(shark_entry(BODY, keys.fingerprint["a"]), shark_row(keys), today=TODAY)
        assert kept() == {} and SHARK_TARBALL not in https.seen, case


def test_a_file_whose_bytes_are_not_the_listed_hash_is_refused(keys, https):
    serve_list(https, BODY + b"x", clearsign(keys, "a", hash_list((SHARK_NAME, BODY))))
    with pytest.raises(supply.FetchError, match="SHA-256 is|bytes"):
        supply.fetch(shark_entry(BODY, keys.fingerprint["a"]), shark_row(keys), today=TODAY)
    assert kept() == {}


def test_a_signed_list_lock_names_its_release_in_both_file_names(keys, https):
    good = shark_entry(BODY, keys.fingerprint["a"])
    assert supply._file_versions("containers/tshark/tool.lock", good) == []
    for signature in ("SIGNATURES-5.0.0.txt", "SIGNATURES.txt", "SIGNATURES-5.0.1", "SIGNATURES-5.0.10.txt", "x/SIGNATURES-5.0.1.txt/latest"):
        found = supply._file_versions("containers/tshark/tool.lock", {**good, "signature": f"https://www.wireshark.org/{signature}"})
        assert len(found) == 1 and "does not carry the lock's version 5.0.1" in found[0], signature
    # The tool's own name is no release file's: Wireshark's tarball holds tshark and dumpcap.
    odd = {**good, "artifacts": [{**good["artifacts"][0], "name": "tshark-5.0.1.tar.xz"}]}
    assert supply._file_versions("containers/tshark/tool.lock", odd) == ["containers/tshark/tool.lock: artifact tshark-5.0.1.tar.xz does not carry the lock's version 5.0.1 in its file name"]
    assert supply.unfetchable(shark_row(keys)) is None and not supply.exempt(shark_row(keys))


def test_one_signed_text_and_no_other_refusing_status_passes_as_a_cleartext_message():
    text = "[GNUPG:] PLAINTEXT 74 0 \n"
    assert supply._signature_problem(text + GOOD, 0, PINNED, cleartext=True) is None
    for status in (GOOD, text + text + GOOD, text + GOOD.replace("GOODSIG", "EXPKEYSIG"), text + GOOD + "[GNUPG:] NODATA 1\n"):
        assert supply._signature_problem(status, 0, PINNED, cleartext=True), status
    assert supply._signature_problem(text + GOOD, 1, PINNED, cleartext=True)


def test_a_file_whose_sum_is_wrong_is_refused_with_its_size_and_first_bytes_in_hexadecimal(tmp_path):
    path = tmp_path / "file"
    path.write_bytes(b"<html>\x1b[2J" + b"x" * 40)
    with pytest.raises(supply.VerifyError) as refused:
        supply.verify_sha256(path, "0" * 64, "nmap artifact file")
    assert str(refused.value).endswith(f"and the lock names {'0' * 64}; it is 50 bytes that begin with 3c 68 74 6d 6c 3e 1b 5b 32 4a 78 78 78 78 78 78 in hexadecimal")
    supply.verify_sha256(path, hashlib.sha256(path.read_bytes()).hexdigest(), "nmap artifact file")
