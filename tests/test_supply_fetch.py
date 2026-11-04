"""The verified fetch: Knight fetches a tool artifact from its official source and keeps it only once it verifies.

`supply.fetch` reaches only the HTTPS hosts the tool's trust row names, redirects included, through a TLS context
built from the pinned certificate bundle (`trust.context`), caps every body, and refuses an artifact whose lock says
it came out less than the row's cooldown ago. For an OpenPGP row the detached signature must verify with the system
`gpgv` against the pinned key alone, and the good signature's primary key must be the row's fingerprint; then the
artifact's SHA-256 must equal the lock's. Only then is it kept, owner-only, at `supply.artifact_path(sha256)` in the
Knight home. A refusal keeps nothing and leaves every earlier artifact as it was.

No test reaches the network: every HTTPS exchange is answered by `FakeHTTPS`, a handler that stands in for urllib's
HTTPS handler and records each address asked for, and the socket layer fails any test that gets past it. The OpenPGP
tests sign with throwaway keys `gpg --batch` makes in a temporary folder; they skip where `gpg` or `gpgv` is missing
and fail under CI instead.
"""

import datetime
import hashlib
import http.client
import io
import os
import shutil
import socket
import ssl
import stat
import subprocess
import tempfile
import threading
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


def test_the_fetch_uses_the_pinned_certificate_bundle(keys, https, monkeypatch):
    calls = []
    real = trust.context

    def spy(*args, **kwargs):
        calls.append((args, kwargs))
        return real(*args, **kwargs)

    monkeypatch.setattr(trust, "context", spy)
    monkeypatch.setattr(ssl, "create_default_context", lambda *a, **k: pytest.fail("the default trust store was used"))
    monkeypatch.setattr(ssl, "_create_default_https_context", lambda *a, **k: pytest.fail("the default trust store "
                                                                                          "was used"))
    serve(https, BODY, keys.sign("a", BODY))
    supply.fetch(entry(BODY, keys.fingerprint["a"]), row(keys), today=TODAY)
    assert calls == [((), {})]
    [context] = set(https.contexts)
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
    assert context.minimum_version >= ssl.TLSVersion.TLSv1_2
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
    playwright = {"artifacts": [{"name": "chromium.zip", "sha256": "0" * 64, "size": None,
                                 "url": "https://cdn.example.com/chromium.zip"}],
                  "folder": "browser", "format": supply.LOCK_FORMAT, "released": "2026-10-01", "signature": "",
                  "signer": {"identity": "", "kind": "none"}, "tier": "repo", "tool": "playwright", "version": "1.0"}
    for tool, lock in (("zap", supply.read_lock("zap", REPO)), ("scrapling", supply.read_lock("crawler", REPO)),
                       ("playwright", playwright)):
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
    assert supply.fetch(supply.read_lock("naabu", REPO), naabu, today=TODAY) == {}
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
