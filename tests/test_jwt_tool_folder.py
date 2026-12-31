"""The jwt_tool image folder, held by its hash lock.

jwt_tool's upstream signs nothing: ticarpi/jwt_tool publishes no release file and no signature, and its tag v2.3.0
names a commit alone. So its trust row is kind none and the folder is held by its pins alone, as invoke-atomic's is:
every file the build fetches is one ADD --checksum line whose address and SHA-256 are an artifact of
containers/jwt_tool/tool.lock (supply._checked_adds), the source archive of that commit and each Python requirement's file from
PyPI; every RUN has no network (supply._sealed_runs); the base is pinned by digest; and pip installs the requirements
offline from those files, each by the hash requirements.txt pins. Failed before the commit: no folder, lock or row.
"""
from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

import pytest

from knight import supply

REPO = Path(__file__).resolve().parents[1]
FOLDER = REPO / "containers/jwt_tool"
COMMIT = "3bc7407cf2222d6a821dcc19c776e5a1b1cb9a9b"
ARCHIVE_SHA256 = "9ba64c43d965b3e5119807354abbb50cd40212a8a41c5fef873875e87d72d76d"
# The requirements jwt_tool's code imports, and what pip installs under them (requests' own four).
REQUIRED = {"certifi", "charset-normalizer", "idna", "pycryptodomex", "ratelimit", "requests", "termcolor", "urllib3"}
REQUIREMENT = re.compile(r"(?P<name>[a-z0-9-]+)==(?P<version>\S+)(?P<hashes>(?: --hash=sha256:[0-9a-f]{64})+)")


def row() -> supply.TrustRow:
    [found] = [r for r in supply.trust_rows(REPO) if r.tool == "jwt_tool"]
    return found


def copy(tmp_path: Path) -> Path:
    shutil.copytree(FOLDER, tmp_path / "jwt_tool")
    return tmp_path / "jwt_tool"


def dockerfile(folder: Path) -> str:
    return (folder / "Dockerfile").read_text(encoding="utf-8")


def rewrite(folder: Path, old: str, new: str) -> None:
    text = dockerfile(folder)
    assert text.count(old) == 1, old
    (folder / "Dockerfile").write_text(text.replace(old, new), encoding="utf-8")


def problems(folder: Path) -> list[str]:
    return supply.pin_problems(folder, supply.read_lock("jwt_tool", REPO), row())


def pinned(name: str) -> dict[str, tuple[str, set[str]]]:
    """Each requirement of a requirements file: its version and the hashes it allows."""
    found = {}
    for line in supply._logical_lines((FOLDER / name).read_text(encoding="utf-8")):
        if line and not line.startswith("#"):
            match = REQUIREMENT.fullmatch(line)
            assert match, line
            found[match["name"]] = (match["version"], set(re.findall(r"[0-9a-f]{64}", match["hashes"])))
    return found


def test_jwt_tool_installs_exempt_by_name_on_a_kind_none_row_with_its_hosts_second_sources_and_cooldown():
    found = row()
    assert (found.kind, found.identity, found.key_file, found.file_sha256) == ("none", "", "", "")
    assert found.hosts == ("github.com", "files.pythonhosted.org")
    assert found.cooldown_days == 7
    sources = " ".join(found.second_source)
    assert "the tag v2.3.0 on github.com/ticarpi/jwt_tool" in sources and "PyPI's SHA-256" in sources
    assert supply.locked_folders(REPO)["jwt_tool"] == "jwt_tool"
    assert "jwt_tool" in supply.NO_IDENTITY_EXEMPT and supply.exempt(found)
    assert supply.EXEMPT_WORDS["jwt_tool"] == supply.EXEMPT_WORDS["invoke-atomic"]


def test_the_lock_agrees_with_its_pins():
    entry = supply.read_lock("jwt_tool", REPO)
    assert (entry["tool"], entry["folder"], entry["version"], entry["tier"]) == ("jwt_tool", "jwt_tool", "2.3.0", "repo")
    assert entry["signer"] == {"identity": "", "kind": "none"} and entry["signature"] == ""
    assert entry["released"] == "2025-05-01"
    assert problems(FOLDER) == []


def test_the_lock_pins_the_tagged_commits_archive_and_one_file_for_each_requirement_and_setuptools():
    artifacts = supply.read_lock("jwt_tool", REPO)["artifacts"]
    archive = artifacts[0]
    assert archive["url"] == f"https://github.com/ticarpi/jwt_tool/archive/{COMMIT}.tar.gz"
    assert archive["sha256"] == ARCHIVE_SHA256
    files = [a["name"] for a in artifacts[1:]]
    assert all(a["url"].startswith("https://files.pythonhosted.org/packages/") for a in artifacts[1:])
    # pycryptodomex is the one requirement with native code: one wheel per architecture the image builds for.
    assert sorted(f for f in files if f.startswith("pycryptodomex-")) == [
        "pycryptodomex-3.24.2-cp37-abi3-manylinux2014_aarch64.manylinux_2_17_aarch64.whl",
        "pycryptodomex-3.24.2-cp37-abi3-manylinux2014_x86_64.manylinux_2_17_x86_64.whl"]
    assert "ratelimit-2.2.1.tar.gz" in files and "setuptools-84.2.1-py3-none-any.whl" in files
    others = [f for f in files if not f.startswith(("pycryptodomex-", "ratelimit-", "setuptools-"))]
    assert all(f.endswith("-py3-none-any.whl") for f in others), others
    assert len(files) == 10


def test_every_requirement_is_pinned_by_the_hash_of_a_file_the_build_adds_and_cprint_is_left_out():
    locked = {a["sha256"] for a in supply.read_lock("jwt_tool", REPO)["artifacts"][1:]}
    requirements, build = pinned("requirements.txt"), pinned("build-requirements.txt")
    assert set(requirements) == REQUIRED and set(build) == {"setuptools"}
    # jwt_tool's own requirements.txt names cprint, which its code never imports (it takes cprint from termcolor).
    assert "cprint" not in requirements
    allowed = set().union(*(hashes for _, hashes in requirements.values()), *(hashes for _, hashes in build.values()))
    assert allowed == locked
    assert len(requirements["pycryptodomex"][1]) == 2 and all(len(h) == 1 for n, (_, h) in requirements.items()
                                                              if n != "pycryptodomex")


def test_the_shared_requirements_are_the_versions_and_hashes_another_image_pins():
    # certifi, termcolor and setuptools are pyrit's lines; requests, idna, charset-normalizer and urllib3 are garak's.
    for name, (version, hashes) in {**pinned("requirements.txt"), **pinned("build-requirements.txt")}.items():
        if name in ("pycryptodomex", "ratelimit"):
            continue
        source = "pyrit" if name in ("certifi", "termcolor", "setuptools") else "garak"
        text = " ".join(supply._logical_lines(
            "\n".join((REPO / "containers" / source / f).read_text(encoding="utf-8") for f in ("requirements.txt", "build-requirements.txt"))))
        assert f"{name}=={version} " in text, (name, source)
        assert all(h in text for h in hashes), (name, source)


def test_no_run_has_the_network_and_pip_installs_offline_by_hash():
    lines = supply._logical_lines(dockerfile(FOLDER))
    runs = [line for line in lines if line.startswith("RUN ")]
    assert len(runs) == 1 and runs[0].startswith("RUN --network=none ")
    installs = [part.strip() for part in runs[0].split("&&") if part.strip().startswith("pip install")]
    assert len(installs) == 2
    for install in installs:
        for flag in ("--no-index", "--find-links=/tmp/wheels", "--require-hashes", "--only-binary=:all:"):
            assert flag in install.split(), (flag, install)
    assert installs[0].endswith("-r /opt/knight/build-requirements.txt")
    assert installs[1].endswith("--no-binary=ratelimit --no-build-isolation -r /opt/knight/requirements.txt")
    # Knight's wrapper is copied in, read and run only, and is the entrypoint.
    assert lines[-3:] == ["COPY --chmod=0555 knight_jwt.py /opt/knight/jwt.py", "USER 65534:65534", 'ENTRYPOINT ["/opt/knight/jwt.py"]']
    adds = [line for line in lines if line.startswith("ADD ")]
    assert len(adds) == len(supply.read_lock("jwt_tool", REPO)["artifacts"]) == 11


def test_a_run_with_the_network_is_refused(tmp_path):
    folder = copy(tmp_path)
    # The one RUN opens with the pinned bundle's check, so its first words are that check's.
    rewrite(folder, "RUN --network=none chmod 0444 /opt/knight/cacert.pem", "RUN chmod 0444 /opt/knight/cacert.pem")
    assert any("a RUN without --network=none as its one flag" in p for p in problems(folder))


def test_an_add_whose_hash_is_not_the_locks_is_refused(tmp_path):
    folder = copy(tmp_path)
    rewrite(folder, f"--checksum=sha256:{ARCHIVE_SHA256}", "--checksum=sha256:" + "0" * 64)
    found = problems(folder)
    assert any("with a SHA-256 no artifact" in p for p in found), found
    assert any(f"{COMMIT}.tar.gz is fetched by 0 ADD lines" in p for p in found), found


def test_a_lock_address_off_the_rows_hosts_is_refused(tmp_path):
    folder = copy(tmp_path)
    entry = supply.read_lock("jwt_tool", REPO)
    moved = dict(entry, artifacts=[dict(entry["artifacts"][0], url=f"https://codeload.github.com/ticarpi/jwt_tool/tar.gz/{COMMIT}.tar.gz")]
                 + entry["artifacts"][1:])
    found = supply.pin_problems(folder, moved, row())
    assert any("codeload.github.com is not one of the hosts" in p for p in found), found


# --- Knight's wrapper, containers/jwt_tool/knight_jwt.py ----------------------------------------------
# The wrapper reads the token as the one frame on its standard input, sends it once as the baseline, stops unless that
# reply holds the canary, then forges the attack's tokens with jwt_tool's own functions (a stand-in here, since jwt_tool
# lives in the image alone) and sends each over its own connection, with certificates checked against its certificate
# authority (CA) bundle.
# Every test below failed before: there was no wrapper.

WRAPPER = FOLDER / "knight_jwt.py"
TARGET_HOST = "app.lab.test"
CANARY = "alice@lab.test"
WHOAMI = "/rest/user/whoami"


def _wrapper():
    """The wrapper loaded as a module, with no bytecode written: a __pycache__ in containers/jwt_tool/ is a file Docker would read
    that the folder's hash leaves out, and the run loop refuses the build while one is there."""
    import importlib.util
    import sys

    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec = importlib.util.spec_from_file_location("knight_jwt_under_test", WRAPPER)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = before
    return module


def _b64(value) -> str:
    import base64
    import json

    return base64.urlsafe_b64encode(json.dumps(value, separators=(",", ":")).encode()).decode().rstrip("=")


# The operator's token, made of parts so no secret scanner reads a whole token in this file.
REAL = ".".join((_b64({"alg": "HS256", "typ": "JWT"}), _b64({"sub": "alice", "role": "user"}), "c2lnbmF0dXJl" + "LWJ5dGVz"))
NONE_TOKENS = [f"{_b64({'alg': spelling, 'typ': 'JWT'})}.{_b64({'sub': 'alice', 'role': 'user'})}." for spelling in ("none", "None", "NONE", "nOnE")]


def _frame(token: bytes):
    import io

    return io.BytesIO(len(token).to_bytes(4, "big") + token)


class _JwtTool:
    """jwt_tool's four forging functions as the wrapper calls them, each keeping the header object it was given."""

    def __init__(self) -> None:
        self.headers: list[dict] = []
        self.keys: list[tuple] = []

        class Key:
            def publickey(self):
                return self

            def exportKey(self, fmt):  # noqa: N802 - jwt_tool's own name
                return b"PUBLIC KEY PEM"

        class RSA:
            @staticmethod
            def generate(bits, e):
                assert (bits, e) == (2048, 65537)
                return Key()

        self.RSA = RSA

    def checkAlgNone(self, head, payload):  # noqa: N802 - jwt_tool's own names
        self.headers.append(head)
        out = []
        for spelling in ("none", "None", "NONE", "nOnE"):
            head["alg"] = spelling
            out.append(f"{_b64(head)}.{payload}.")
        return out

    def checkNullSig(self, contents):  # noqa: N802
        return contents.decode() + "."

    def checkPsySig(self, head, payload):  # noqa: N802
        self.headers.append(head)
        head["alg"] = "ES256"
        return f"{_b64(head)}.{payload}.MAYCAQACAQA"

    def jwksEmbed(self, head, payload):  # noqa: N802
        self.headers.append(head)
        self.keys.append(self.getRSAKeyPair())
        head.update(alg="RS256", jwk={"kty": "RSA", "kid": "jwt_tool"})
        return "c2lnbmVk", f"{_b64(head)}.{_b64(payload)}"


class _Server:
    """A one-origin server on 127.0.0.1 that keeps each request it answers; `answer` maps the bearer token to a reply."""

    def __init__(self, answer, tls=None) -> None:
        import http.server
        import threading

        self.seen: list[dict] = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802 - the server's own name
                token = self.headers.get("Authorization", "").removeprefix("Bearer ")
                outer.seen.append({"path": self.path, "host": self.headers.get("Host"), "token": token, "cache": self.headers.get("Cache-Control"),
                                   "proxy": [k for k in self.headers if k.lower().startswith("proxy")]})
                status, body = answer(token)
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        if tls is not None:
            self.httpd.socket = tls.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(5)


def _argv(port: int, attack: str = "alg_none", scheme: str = "http", **change: str) -> list[str]:
    given = {"--attack": attack, "--address": "127.0.0.1", "--host": TARGET_HOST, "--scheme": scheme, "--port": str(port),
             "--path": WHOAMI, "--canary": CANARY, "--rate": "1000", "--rounds": "1"} | change
    return ["live", *[word for pair in given.items() for word in pair]]


def _accepts_none(token: str):
    """The real token's reply holds the canary, and so does the first alg none spelling's: that one is accepted."""
    if token in (REAL, NONE_TOKENS[0]):
        return 200, ('{"user":"' + CANARY + '"}').encode()
    return 401, b'{"error":"unauthorized"}'


def test_the_wrapper_sends_the_real_token_once_then_each_forged_token_and_prints_one_knight_jwt_line_each(capsys):
    import hashlib

    from knight import parse

    wrapper, jt = _wrapper(), _JwtTool()
    with _Server(_accepts_none) as server:
        assert wrapper.live(_argv(server.port), _frame(REAL.encode()), jt) == 0
    out, err = capsys.readouterr()
    assert err == ""
    # The lines are the form 4.3's parser reads, one for each forged request and none for the baseline.
    records = parse.jwt_tool_v1(out.encode())
    assert [(r["attack"], r["status"], r["matches_baseline"]) for r in records] == [
        ("alg_none", 200, True), ("alg_none", 401, False), ("alg_none", 401, False), ("alg_none", 401, False)]
    assert [r["forged_jwt_sha256"] for r in records] == [hashlib.sha256(t.encode()).hexdigest() for t in NONE_TOKENS]
    # The real token went once, first; every request went to the call's path with its host and named no proxy.
    assert [s["token"] for s in server.seen] == [REAL, "", *NONE_TOKENS]
    assert all(s["path"] == WHOAMI and s["host"] == f"{TARGET_HOST}:{server.port}" and s["proxy"] == [] for s in server.seen)
    # No token is printed, and jwt_tool was given a header of its own, never the one parsed from the frame.
    assert REAL not in out and not any(t in out for t in NONE_TOKENS)
    assert len(jt.headers) == 1 and jt.headers[0] == {"alg": "nOnE", "typ": "JWT"}


def test_each_attack_sends_its_own_forged_tokens_and_jwks_inject_signs_with_a_key_made_in_memory(capsys):
    from knight import parse

    for attack, count in (("null_sig", 1), ("psychic_sig", 1), ("jwks_inject", 1)):
        wrapper, jt = _wrapper(), _JwtTool()
        with _Server(_accepts_none) as server:
            assert wrapper.live(_argv(server.port, attack), _frame(REAL.encode()), jt) == 0
        records = parse.jwt_tool_v1(capsys.readouterr().out.encode())
        assert [r["attack"] for r in records] == [attack] * count and len(server.seen) == count + 2
        assert [s["token"] for s in server.seen[:2]] == [REAL, ""] and server.seen[2]["token"] not in (REAL, "")
    assert jt.keys == [(b"PUBLIC KEY PEM", jt.keys[0][1])]
    # key_confusion waits for a typed public key input, so the wrapper refuses it as an argument.
    assert wrapper.ATTACKS == ("alg_none", "null_sig", "psychic_sig", "jwks_inject")


def test_the_canary_counts_only_in_a_reply_that_says_it_worked(capsys):
    # An error page may repeat the user it refuses, so the canary in a reply outside 200 to 299 is no
    # authorized reply, the baseline's or a forged token's. Failed before: a 403 page naming the user read as accepted.
    wrapper = _wrapper()
    page = ('{"user":"' + CANARY + '"}').encode()
    with _Server(lambda token: (200 if token == REAL else 403, page)) as server:
        assert wrapper.live(_argv(server.port), _frame(REAL.encode()), _JwtTool()) == 0
    lines = [json.loads(each) for each in capsys.readouterr().out.splitlines()]
    assert [(each["status"], each["canary_found"]) for each in lines] == [(403, False)] * len(NONE_TOKENS)
    for status in (199, 204, 299, 300, 401, 500):
        assert json.loads(wrapper.line("alg_none", status, page, CANARY.encode(), REAL))["canary_found"] is (200 <= status <= 299), status
    with _Server(lambda token: (401, page)) as server:
        assert wrapper.live(_argv(server.port), _frame(REAL.encode()), _JwtTool()) == 1
        assert [s["token"] for s in server.seen] == [REAL]
    assert capsys.readouterr() == ("", "no_canary\n")


def test_a_baseline_reply_without_the_canary_sends_no_forged_token(capsys):
    wrapper = _wrapper()
    with _Server(lambda token: (200, b'{"user":"someone else"}')) as server:
        assert wrapper.live(_argv(server.port), _frame(REAL.encode()), _JwtTool()) == 1
    out, err = capsys.readouterr()
    assert (out, err) == ("", "no_canary\n")
    assert [s["token"] for s in server.seen] == [REAL]


def _san(name: str):
    """The subject alternative name of `name`: an IP address entry for an address, as TLS clients read one, else a name."""
    import ipaddress

    from cryptography import x509

    try:
        return x509.IPAddress(ipaddress.ip_address(name))
    except ValueError:
        return x509.DNSName(name)


def _certificate(tmp_path, name: str, ca=None):
    """A key and certificate for `name` in PEM files under tmp_path: a certificate authority's when `ca` is None and
    name is "ca", else one `ca` (a (key, certificate) pair) signs, or one the key signs itself when `ca` is "self"."""
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.UTC)
    signer_key, issuer = (ca[0], ca[1].subject) if isinstance(ca, tuple) else (key, subject)
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key())
               .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5))
               .not_valid_after(now + datetime.timedelta(days=1))
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer_key.public_key()), critical=False))
    if ca is None:
        builder = (builder.add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                   .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                                data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
                                                encipher_only=False, decipher_only=False), critical=True))
    else:
        builder = (builder.add_extension(x509.SubjectAlternativeName([_san(name)]), critical=False)
                   .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False))
    certificate = builder.sign(signer_key, hashes.SHA256())
    tag = f"{name}-{'ca' if ca is None else 'self' if ca == 'self' else 'leaf'}"
    (tmp_path / f"{tag}.pem").write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    (tmp_path / f"{tag}.key").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                            serialization.NoEncryption()))
    return key, certificate, tmp_path / f"{tag}.pem", tmp_path / f"{tag}.key"


def _tls(cert, key):
    import ssl

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    return context


def test_https_checks_the_servers_certificate_for_the_calls_host_and_a_self_signed_one_is_refused_before_any_token(tmp_path, capsys):
    # jwt_tool's sendToken checks no certificate, so the wrapper sends every request itself, checking the
    # certificate against its CA bundle and the call's host while it connects to the approved address. A self-signed
    # server, or one whose certificate names another host, is refused in the handshake, before the baseline is sent.
    ca_key, ca_cert, ca_pem, _ = _certificate(tmp_path, "ca")
    _, _, leaf_pem, leaf_key = _certificate(tmp_path, TARGET_HOST, (ca_key, ca_cert))
    _, _, self_pem, self_key = _certificate(tmp_path, TARGET_HOST, "self")
    _, _, other_pem, other_key = _certificate(tmp_path, "other.lab.test", (ca_key, ca_cert))
    wrapper = _wrapper()
    wrapper.BUNDLE = str(ca_pem)
    with _Server(_accepts_none, _tls(leaf_pem, leaf_key)) as server:
        assert wrapper.live(_argv(server.port, scheme="https"), _frame(REAL.encode()), _JwtTool()) == 0
    assert [s["token"] for s in server.seen] == [REAL, "", *NONE_TOKENS]
    capsys.readouterr()
    for cert, key in ((self_pem, self_key), (other_pem, other_key)):
        with _Server(_accepts_none, _tls(cert, key)) as server:
            assert wrapper.live(_argv(server.port, scheme="https"), _frame(REAL.encode()), _JwtTool()) == 1
        assert capsys.readouterr() == ("", "tls_failed\n")
        assert server.seen == []


def test_an_address_host_must_be_the_approved_address_and_its_certificate_must_name_it(tmp_path, capsys):
    # A call to an IPv4 address target names it as its host, which must be the address the
    # gate approved, and under https the certificate must hold that address. Failed before: an address was no host.
    wrapper = _wrapper()
    here = {"--host": "127.0.0.1"}
    with _Server(_accepts_none) as server:
        assert wrapper.live(_argv(server.port, **here), _frame(REAL.encode()), _JwtTool()) == 0
        assert [s["token"] for s in server.seen] == [REAL, "", *NONE_TOKENS]
        assert {s["host"] for s in server.seen} == {f"127.0.0.1:{server.port}"}
        capsys.readouterr()
        server.seen.clear()
        assert wrapper.live(_argv(server.port, **{"--host": "127.0.0.2"}), _frame(REAL.encode()), _JwtTool()) == 1
        assert capsys.readouterr() == ("", "bad_argument\n") and server.seen == []
    ca_key, ca_cert, ca_pem, _ = _certificate(tmp_path, "ca")
    wrapper.BUNDLE = str(ca_pem)
    _, _, right_pem, right_key = _certificate(tmp_path, "127.0.0.1", (ca_key, ca_cert))
    with _Server(_accepts_none, _tls(right_pem, right_key)) as server:
        assert wrapper.live(_argv(server.port, scheme="https", **here), _frame(REAL.encode()), _JwtTool()) == 0
        assert [s["token"] for s in server.seen] == [REAL, "", *NONE_TOKENS]
    capsys.readouterr()
    # A certificate for a name, or for another address, is refused in the handshake, before any token.
    for name in (TARGET_HOST, "127.0.0.2"):
        _, _, pem, key = _certificate(tmp_path, name, (ca_key, ca_cert))
        with _Server(_accepts_none, _tls(pem, key)) as server:
            assert wrapper.live(_argv(server.port, scheme="https", **here), _frame(REAL.encode()), _JwtTool()) == 1
        assert capsys.readouterr() == ("", "tls_failed\n") and server.seen == [], name


def test_a_bad_frame_or_argument_stops_in_one_word_that_quotes_nothing_and_sends_nothing(capsys):
    wrapper = _wrapper()
    marker = "zz-marker-77"
    frames = {
        "bad_frame": [b"", b"\x00\x00", (5).to_bytes(4, "big") + b"short", (4097).to_bytes(4, "big") + b"x" * 4097,
                      _frame(REAL.encode()).getvalue() + b"x", (20).to_bytes(4, "big") + b"a" * 19 + b"\x7f"],
        "not_a_jwt": [_frame(b"a" * 20).getvalue(), _frame(b"a.b.c.d" + b"e" * 16).getvalue(),
                      _frame(f"{_b64(['list'])}.{_b64({'a': 1})}.".encode()).getvalue(),
                      _frame(f"{_b64({'typ': 'JWT'})}.{_b64({'a': 1})}.".encode()).getvalue()],
    }
    with _Server(_accepts_none) as server:
        for word, given in frames.items():
            for data in given:
                import io

                assert wrapper.live(_argv(server.port), io.BytesIO(data), _JwtTool()) == 1
                assert capsys.readouterr() == ("", f"{word}\n"), data[:12]
        for change in ({"--attack": "key_confusion"}, {"--host": "10.20.0.5"}, {"--host": "127.0.0.01"}, {"--host": "::1", "--address": "::1"}, {"--host": marker.upper()},
                       {"--path": "//evil.test/x"}, {"--path": "/a/../b"}, {"--path": f"/x?{marker}=1"},
                       {"--canary": f"{marker} space"}, {"--canary": "abc"}, {"--scheme": "ftp"}, {"--port": "0"},
                       {"--rate": "0"}, {"--address": marker}, {"--proxy": "http://127.0.0.1:1"}, {"--rounds": "2"}, {"--rounds": "0"}):
            argv = _argv(server.port) + [w for pair in change.items() for w in pair] if "--proxy" in change else _argv(server.port, **change)
            assert wrapper.live(argv, _frame(REAL.encode()), _JwtTool()) == 1
            out, err = capsys.readouterr()
            assert (out, err) == ("", "bad_argument\n"), change
        assert server.seen == []


# The wrapper against the lab's own stand-in provider, over a socket. The forging
# functions are this file's stand-ins, since jwt_tool itself is in the image alone. Failed before: the provider had no path
# that took a forged token, so nothing in the lab could show a live attack that works.
def test_the_live_wrapper_finds_the_labs_unsigned_token_weakness_and_nothing_on_its_sound_path(capsys):
    import test_lab
    import yaml

    from knight import parse

    server = test_lab._identity_server()
    key = yaml.safe_load((REPO / "lab" / "answers" / "identity.yaml").read_text(encoding="utf-8"))
    [planted] = [row for row in key["findings"] if row["profile"] == "live"]
    wrapper = _wrapper()

    def seen(port, path, attack):
        # A fresh token for each run, as an operator signs in for one: the forged ones carry its claims.
        token = test_lab._identity_token(server, test_lab._identity_code(server)).body["access_token"]
        argv = _argv(port, attack, **{"--host": key["host"], "--path": path, "--canary": planted["canary"]})
        assert wrapper.live(argv, _frame(token.encode()), _JwtTool()) == 0, capsys.readouterr().err
        records = parse.jwt_tool_v1(capsys.readouterr().out.encode())
        return [(r["attack"], r["status"], r["matches_baseline"]) for r in records]

    assert set(wrapper.ATTACKS) == {"alg_none", "null_sig", "psychic_sig", "jwks_inject"}
    with test_lab._identity_up(server) as port:
        # The attack the answer key names works by one of its four spellings, and is refused in the other three.
        assert seen(port, planted["path"], planted["attack"]) == [("alg_none", 200, True)] + [("alg_none", 401, False)] * 3
        for attack in sorted(set(wrapper.ATTACKS) - {planted["attack"]}):
            assert seen(port, planted["path"], attack) == [(attack, 401, False)], attack
        # The control: on the sound path the baseline is taken and no forged token is.
        for attack in wrapper.ATTACKS:
            assert {(status, held) for _, status, held in seen(port, planted["refused_at"], attack)} == {(401, False)}, attack


# One request with no token after the operator's own and before the first forged
# one, whose reply must lack the canary; else the word open_page and no forged token goes out. Each test failed before:
# the wrapper sent no control, so a page that shows its canary to anyone read as four forged tokens taken.
def test_a_page_that_shows_its_canary_to_anyone_stops_with_open_page_before_any_forged_token(capsys):
    wrapper = _wrapper()
    with _Server(lambda token: (200, ('{"user":"' + CANARY + '"}').encode())) as server:
        assert wrapper.live(_argv(server.port), _frame(REAL.encode()), _JwtTool()) == 1
        assert [s["token"] for s in server.seen] == [REAL, ""]
    assert capsys.readouterr() == ("", "open_page\n")


def test_a_store_in_front_that_keeps_the_first_reply_stops_with_open_page(capsys):
    # A cache that kept the operator's reply answers every later request with it, the control among them.
    wrapper = _wrapper()
    first: list[tuple[int, bytes]] = []

    def cached(token):
        if not first:
            first.append(_accepts_none(token))
        return first[0]

    with _Server(cached) as server:
        assert wrapper.live(_argv(server.port), _frame(REAL.encode()), _JwtTool()) == 1
        assert [s["token"] for s in server.seen] == [REAL, ""]
    assert capsys.readouterr() == ("", "open_page\n")


def test_a_server_that_takes_any_signature_but_refuses_no_token_still_shows_every_forged_token_taken(capsys):
    # The worst flaw is still reported: the control is refused, and every forged token is taken.
    from knight import parse

    wrapper = _wrapper()
    with _Server(lambda token: (401, b"{}") if token == "" else (200, ('{"user":"' + CANARY + '"}').encode())) as server:
        assert wrapper.live(_argv(server.port), _frame(REAL.encode()), _JwtTool()) == 0
    records = parse.jwt_tool_v1(capsys.readouterr().out.encode())
    assert [r["matches_baseline"] for r in records] == [True] * len(NONE_TOKENS)


def test_rounds_three_sends_the_attacks_tokens_three_times_after_one_baseline_and_one_control(capsys, monkeypatch):
    # One signed fresh call holds knight verify's three looks; the operator's token goes once.
    from knight import parse

    wrapper = _wrapper()
    monkeypatch.setattr(wrapper.time, "sleep", lambda seconds: None)
    with _Server(_accepts_none) as server:
        assert wrapper.live(_argv(server.port, **{"--rounds": "3"}), _frame(REAL.encode()), _JwtTool()) == 0
        assert [s["token"] for s in server.seen] == [REAL, "", *NONE_TOKENS * 3]
    records = parse.jwt_tool_v1(capsys.readouterr().out.encode())
    assert [r["matches_baseline"] for r in records] == [True, False, False, False] * 3
    parse.jwt_check(records, "alg_none", rounds=3)
    for whole, held, rounds in ((True, records[:4], 3), (True, records, 1), (False, records, 2)):
        with pytest.raises(parse.ParseError):
            parse.jwt_check(held, "alg_none", whole=whole, rounds=rounds)
    parse.jwt_check(records[:5], "alg_none", whole=False, rounds=3)


def test_the_profile_passes_its_rounds_and_counts_the_control_in_its_estimate():
    import yaml

    prof = yaml.safe_load((REPO / "profiles" / "identity" / "jwt_tool.live.yaml").read_text(encoding="utf-8"))
    assert prof["inputs"]["rounds"] == {"type": "enum", "values": ["1", "3"], "default": "1"}
    assert all(argv[-2:] == ["--rounds", "{inputs.rounds}"] for argv in prof["argv_by_profile"].values())
    assert prof["estimate"]["requests_at_least"] == {"http": 3, "https": 3} and "one control request with no token" in prof["estimate"]["more_when"]


def test_the_identity_page_says_the_control_and_the_rounds():
    page = (REPO / "docs" / "tools" / "identity.md").read_text(encoding="utf-8")
    assert "it then sends one request with no token, the control, and stops with `open_page`" in page
    assert "`rounds`, 1 or, for `knight verify`'s one fresh call, 3" in page


def test_three_rounds_wait_five_seconds_before_the_second_and_the_third_and_one_round_waits_none(capsys, monkeypatch):
    # "seconds apart" is made true. Failed before: the rounds were 1/rate apart.
    wrapper = _wrapper()
    slept: list[float] = []
    monkeypatch.setattr(wrapper.time, "sleep", slept.append)
    for rounds, pauses in (("3", 2), ("1", 0)):
        slept.clear()
        with _Server(_accepts_none) as server:
            assert wrapper.live(_argv(server.port, **{"--rounds": rounds}), _frame(REAL.encode()), _JwtTool()) == 0
        capsys.readouterr()
        assert slept.count(wrapper.ROUND_PAUSE) == pauses and wrapper.ROUND_PAUSE == 5.0, (rounds, slept)
    import yaml

    prof = yaml.safe_load((REPO / "profiles" / "identity" / "jwt_tool.live.yaml").read_text(encoding="utf-8"))
    assert prof["timeout_seconds"] == 130


def test_the_safety_page_and_the_profile_say_the_control_and_the_rounds():
    # The page a client reads said five requests at most and nothing of the control.
    row = next(line for line in (REPO / "docs" / "SAFETY.md").read_text(encoding="utf-8").splitlines() if line.startswith("| `jwt_tool.live` |"))
    assert "five requests at most" not in row
    for phrase in ("one GET with no token at all, the control", "`open_page`", "six requests at most", "five seconds apart", "fourteen requests at most"):
        assert phrase in row, phrase
    head = (REPO / "profiles" / "identity" / "jwt_tool.live.yaml").read_text(encoding="utf-8")
    assert "the control, and stops with open_page" in head and "three times over, five seconds apart" in head


# Knight's own kill at the profile's time limit parses nothing, so a forged token taken before a slow
# server stalls the run was lost with no word. The wrapper's own deadline, under that limit, stops it first with `timeout`,
# and the lines printed before it stand. Failed before: the wrapper had no deadline for the whole run.
def test_a_run_past_the_wrappers_deadline_stops_with_timeout_and_keeps_the_taken_line(capsys, monkeypatch):
    import yaml

    from knight import parse

    wrapper = _wrapper()
    now = [0.0]
    monkeypatch.setattr(wrapper, "_now", lambda: now[0])
    sent = wrapper.send

    def slow(a, token):
        got = sent(a, token)
        now[0] += 50.0
        return got

    monkeypatch.setattr(wrapper, "send", slow)
    with _Server(_accepts_none) as server:
        assert wrapper.live(_argv(server.port), _frame(REAL.encode()), _JwtTool()) == 1
        assert [s["token"] for s in server.seen] == [REAL, "", NONE_TOKENS[0]]
    out, err = capsys.readouterr()
    assert err == "timeout\n"
    assert [r["matches_baseline"] for r in parse.jwt_tool_v1(out.encode())] == [True]
    prof = yaml.safe_load((REPO / "profiles" / "identity" / "jwt_tool.live.yaml").read_text(encoding="utf-8"))
    assert wrapper.DEADLINE == 110.0 and wrapper.DEADLINE + 2 * wrapper.ROUND_PAUSE <= prof["timeout_seconds"]


def test_a_body_sent_a_byte_at_a_time_cannot_hold_the_run_past_its_deadline():
    # The body is read a piece at a time with the deadline asked before each read.
    text = (FOLDER / "knight_jwt.py").read_text(encoding="utf-8")
    assert "reply.read1(" in text and "reply.read(MAX_REPLY + 1)" not in text and "sock.settimeout(_left(a))" in text


def test_the_cleanup_line_names_what_stays_on_the_clients_service():
    # Failed before: the line said "nothing to undo" and named neither the token nor the logs.
    import yaml

    cleanup = yaml.safe_load((REPO / "profiles" / "identity" / "jwt_tool.live.yaml").read_text(encoding="utf-8"))["cleanup"]
    for phrase in ("access and gateway logs", "the operator's real token", "until the token's exp", "a session the application opened",
                   "kid jwt_tool", "Retire the operator's token", "clear or rotate the sessions and the logs"):
        assert phrase in cleanup, phrase


def _slow_header_server(first: int):
    """A raw server on 127.0.0.1 that answers the first `first` requests as _accepts_none does, then sends a status line and
    one header byte every tenth of a second, for a long time: a reply that never ends its headers."""
    import socket
    import threading
    import time as clock

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    seen: list[str] = []

    def serve():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            with conn:
                data = b""
                while b"\r\n\r\n" not in data:
                    piece = conn.recv(4096)
                    if not piece:
                        break
                    data += piece
                token = next((line.split(b"Bearer ", 1)[1].decode() for line in data.split(b"\r\n") if line.startswith(b"Authorization:")), "")
                seen.append(token)
                try:
                    if len(seen) <= first:
                        status, body = _accepts_none(token)
                        conn.sendall(f"HTTP/1.1 {status} X\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body)
                    else:
                        conn.sendall(b"HTTP/1.1 200 OK\r\nX-Slow: ")
                        for _ in range(600):
                            conn.sendall(b"a")
                            clock.sleep(0.1)
                except OSError:
                    pass

    threading.Thread(target=serve, daemon=True).start()
    return listener, seen


def test_a_header_sent_a_byte_at_a_time_cannot_outlast_the_deadline_and_the_taken_line_stands(capsys, monkeypatch):
    # The status line and the headers are read inside http.client, where _left is never asked, so
    # one alarm holds the whole run to DEADLINE. Failed before: the run waited on the header for as long as it came.
    from knight import parse

    wrapper = _wrapper()
    monkeypatch.setattr(wrapper, "DEADLINE", 1.5)
    listener, seen = _slow_header_server(first=3)
    try:
        assert wrapper.live(_argv(listener.getsockname()[1]), _frame(REAL.encode()), _JwtTool()) == 1
    finally:
        listener.close()
    out, err = capsys.readouterr()
    assert err == "timeout\n" and seen[:3] == [REAL, "", NONE_TOKENS[0]]
    assert [r["matches_baseline"] for r in parse.jwt_tool_v1(out.encode())] == [True]


def test_a_canary_that_stands_in_the_tokens_own_claims_stops_the_run_before_any_request(capsys):
    # The forged tokens carry the operator's claims, and an error page that repeats them would read
    # as taken. Failed before: the run sent every forged token.
    import base64

    def b64(value):
        return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()

    claimed = ".".join((b64({"alg": "HS256", "typ": "JWT"}), b64({"sub": "alice", "email": CANARY}), "c2ln"))
    wrapper = _wrapper()
    with _Server(_accepts_none) as server:
        assert wrapper.live(_argv(server.port), _frame(claimed.encode()), _JwtTool()) == 1
        assert server.seen == []
    assert capsys.readouterr() == ("", "canary_in_token\n")


def test_every_request_asks_no_store_to_answer_for_the_server(capsys):
    # Failed before: no request named Cache-Control.
    wrapper = _wrapper()
    with _Server(_accepts_none) as server:
        assert wrapper.live(_argv(server.port), _frame(REAL.encode()), _JwtTool()) == 0
        assert server.seen and {s["cache"] for s in server.seen} == {"no-cache"}
    capsys.readouterr()


def test_the_scope_page_asks_for_a_canary_the_token_does_not_hold():
    page = (REPO / "docs" / "scope.md").read_text(encoding="utf-8")
    assert "such as a test user's email address" not in page
    assert "which the service adds itself and the token does not hold" in page and "`canary_in_token`" in page


def test_the_labs_canary_is_a_word_the_provider_adds_and_no_token_holds():
    # The answer key's canary was the token's own subject, which the wrapper now refuses.
    import yaml

    import test_lab

    key = yaml.safe_load((REPO / "lab" / "answers" / "identity.yaml").read_text(encoding="utf-8"))
    [planted] = [row for row in key["findings"] if row["profile"] == "live"]
    server = test_lab._identity_server()
    assert planted["canary"] == server.ACCOUNT_RECORD and planted["canary"] != server.SUBJECT


def test_the_canary_in_other_letters_or_in_a_key_written_twice_stops_the_run_too(capsys):
    # Failed before: the check read the parsed claims as they were spelled, and the last of two keys.
    import base64

    def raw(text):
        return base64.urlsafe_b64encode(text.encode()).rstrip(b"=").decode()

    head = raw('{"alg":"HS256","typ":"JWT"}')
    for payload in ('{"sub":"alice","email":"ALICE@lab.test"}', '{"sub":"alice","email":"alice@lab.test","email":"x"}'):
        wrapper = _wrapper()
        with _Server(_accepts_none) as server:
            assert wrapper.live(_argv(server.port), _frame(f"{head}.{raw(payload)}.c2ln".encode()), _JwtTool()) == 1
            assert server.seen == [], payload
        assert capsys.readouterr() == ("", "canary_in_token\n"), payload


@pytest.mark.parametrize("busy_at, status", [(0, 429), (0, 503), (1, 503), (1, 408)], ids=["baseline 429", "baseline 503", "control 503", "control 408"])
def test_a_busy_or_broken_service_on_the_operators_token_or_the_control_stops_the_run_with_busy(capsys, busy_at, status):
    # A busy or broken service says nothing of the check. Failed before: a busy baseline
    # read as no_canary, and a busy control let every forged token go out.
    wrapper = _wrapper()
    count = [0]

    def answer(token):
        count[0] += 1
        return (status, b"{}") if count[0] == busy_at + 1 else _accepts_none(token)

    with _Server(answer) as server:
        assert wrapper.live(_argv(server.port), _frame(REAL.encode()), _JwtTool()) == 1
        assert [s["token"] for s in server.seen] == [REAL, ""][:busy_at + 1]
    assert capsys.readouterr() == ("", "busy\n")
    assert wrapper.BUSY == frozenset((408, 429, *range(500, 600)))


# --- The offline mode ------------------------------------------------------------
# Failed before: the wrapper had the live mode alone, so WORDS and offline were not in it. The list here is the
# test's own, held to its own hash: the image's list is jwt_tool's and is on no path of this repo.

OFFLINE_ARGV = ["offline", "--list", "common"]
OFFLINE_WORDS = [b"hunter2", b"secret", b"has a space", b"`back[tick]`", b"w" * 72]


def _offline_wrapper(tmp_path, monkeypatch, words=OFFLINE_WORDS):
    """The wrapper with `words` as its pinned list, and every way it could open a connection made to raise."""
    import hashlib

    wrapper = _wrapper()
    data = b"\n".join(words) + b"\n"
    (tmp_path / "words.txt").write_bytes(data)
    monkeypatch.setattr(wrapper, "WORDS", str(tmp_path / "words.txt"))
    monkeypatch.setattr(wrapper, "WORDS_SHA256", hashlib.sha256(data).hexdigest())
    monkeypatch.setattr(wrapper, "WORDS_COUNT", len(words))

    def no_socket(*args, **kwargs):
        raise AssertionError("the offline mode opened a socket")

    for name in ("socket", "create_connection", "socketpair", "getaddrinfo"):
        monkeypatch.setattr(wrapper.socket, name, no_socket)
    return wrapper


def _signed(alg: str, word: bytes) -> bytes:
    """A token signed under `word` by the HMAC `alg` names, built here and by none of the wrapper's code."""
    import base64
    import hashlib
    import hmac

    contents = f"{_b64({'alg': alg, 'typ': 'JWT'})}.{_b64({'sub': 'alice', 'role': 'user'})}".encode()
    mac = hmac.new(word, contents, {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}[alg]).digest()
    return contents + b"." + base64.urlsafe_b64encode(mac).rstrip(b"=")


def _offline_line(wrapper, capsys, token: bytes) -> tuple[bytes, dict]:
    """The one line of an offline run over `token`, which must end 0 with nothing on standard error, and its object."""
    assert wrapper.offline(OFFLINE_ARGV, _frame(token)) == 0
    out, err = capsys.readouterr()
    assert err == ""
    return out.encode(), json.loads(out)


def test_offline_says_the_word_of_the_list_that_signs_the_token_in_one_line_the_parser_reads(tmp_path, monkeypatch, capsys):
    import jwtline

    from knight import parse

    wrapper = _offline_wrapper(tmp_path, monkeypatch)
    for alg in ("HS256", "HS384", "HS512"):
        for word in OFFLINE_WORDS:
            token = _signed(alg, word)
            line, row = _offline_line(wrapper, capsys, token)
            assert tuple(row) == jwtline.KEYS and row["format"] == jwtline.FORMAT
            assert (row["alg"], row["found"], row["word"]) == (alg, True, word.decode())
            # The form tests/jwtline.py writes by hand, with this run's own salt in it.
            assert line == jwtline.line(alg, word.decode(), salt=row["salt"]) and len(line) == jwtline.LENGTH
            assert parse.jwt_offline_v1(line) == [{"alg": alg, "found": True, "basis": {"found": "derived"}}]
            # The token is in no part of the line.
            assert not any(part in line for part in token.split(b"."))


def test_offline_says_found_false_for_a_key_on_no_list_and_null_for_an_algorithm_it_does_not_try(tmp_path, monkeypatch, capsys):
    import jwtline

    from knight import parse

    wrapper = _offline_wrapper(tmp_path, monkeypatch)
    tried = []
    real = wrapper.hmac.new
    monkeypatch.setattr(wrapper, "hmac", type("Hmac", (), {"new": staticmethod(lambda *a: tried.append(a[0]) or real(*a)),
                                                           "compare_digest": staticmethod(wrapper.hmac.compare_digest)}))
    line, row = _offline_line(wrapper, capsys, _signed("HS256", b"on-no-list"))
    assert (row["alg"], row["found"], row["word"], len(line)) == ("HS256", False, None, jwtline.LENGTH)
    # The empty key goes first, a case of its own, since no list holds it.
    assert tried == [b"", *OFFLINE_WORDS]
    # The word at the head of the list is no shorter a run than one that is not on it: every word is tried.
    tried.clear()
    _offline_line(wrapper, capsys, _signed("HS256", OFFLINE_WORDS[0]))
    assert tried == [b"", *OFFLINE_WORDS]
    tried.clear()
    # An asymmetric token, an unsigned one in each spelling and a made-up algorithm: said, and not one key tried, so found is
    # null and no answer about the key. Failed before: found was false, as for a key that held.
    for alg, said in (("RS256", "other"), ("ES256", "other"), ("hs256", "other"), ("zz-marker-77", "other"),
                      ("none", "none"), ("None", "none"), ("NONE", "none"), ("nOnE", "none")):
        token = f"{_b64({'alg': alg, 'typ': 'JWT'})}.{_b64({'sub': 'alice'})}.".encode()
        line, row = _offline_line(wrapper, capsys, token)
        assert (row["alg"], row["found"], row["word"]) == (said, None, None), alg
        [record] = parse.jwt_offline_v1(line)
        assert b"zz-marker-77" not in line and (record["alg"], record["found"]) == (said, None)
    assert tried == []


def test_offline_finds_the_empty_key_which_is_on_no_list(tmp_path, monkeypatch, capsys):
    # A token signed under no key at all is the weakest there is. Failed before: found was false.
    import jwtline

    from knight import parse

    wrapper = _offline_wrapper(tmp_path, monkeypatch)
    for alg in ("HS256", "HS384", "HS512"):
        line, row = _offline_line(wrapper, capsys, _signed(alg, b""))
        assert (row["found"], row["word"], len(line)) == (True, "", jwtline.LENGTH)
        assert parse.jwt_offline_v1(line) == [{"alg": alg, "found": True, "basis": {"found": "derived"}}]


def test_offline_ends_in_fault_over_a_list_with_a_word_its_line_cannot_say(tmp_path, monkeypatch, capsys):
    # Such a word would sign the token and then end in fault, and the find would be lost. The list is
    # refused when it is read, whatever signs the token. Failed before: only the word that signed was looked at.
    for odd in ("caf\u00e9".encode(), b"bell\x07ring", b"\xff\xfe"):
        wrapper = _offline_wrapper(tmp_path, monkeypatch, [b"secret", odd])
        assert wrapper.offline(OFFLINE_ARGV, _frame(_signed("HS256", b"secret"))) == 1
        assert capsys.readouterr() == ("", "fault\n"), odd


def test_the_hash_and_the_length_of_an_offline_line_give_no_word_back(tmp_path, monkeypatch, capsys):
    # A run record, a chain entry and a report hold the SHA-256 and could hold the size of the evidence. Over a line that
    # said the word and no more, the 129 words of the list are 129 hashes to try.
    import hashlib

    import jwtline

    wrapper = _offline_wrapper(tmp_path, monkeypatch)
    token = _signed("HS256", b"secret")
    (first, row), (second, other) = (_offline_line(wrapper, capsys, token) for _ in range(2))
    assert re.fullmatch(r"[0-9a-f]{64}", row["salt"]) and row["salt"] != other["salt"] and first != second
    missed, _ = _offline_line(wrapper, capsys, _signed("HS256", b"on-no-list"))
    assert {len(first), len(second), len(missed)} == {jwtline.LENGTH}
    # Without the salt a reader has nothing to try the words with: no guess made of every other part of the line hits.
    held = {hashlib.sha256(first).hexdigest(), hashlib.sha256(second).hexdigest()}
    for word in OFFLINE_WORDS:
        for salt in ("", "0" * 64, jwtline.SALT):
            assert hashlib.sha256(jwtline.line("HS256", word.decode(), salt=salt)).hexdigest() not in held


def test_offline_stops_in_one_word_that_quotes_nothing(tmp_path, monkeypatch, capsys):
    import io

    wrapper = _offline_wrapper(tmp_path, monkeypatch)
    marker, good = "zz-marker-77", _signed("HS256", b"secret")
    head, body, _ = good.split(b".")
    for word, data in (("bad_frame", b""), ("bad_frame", (5).to_bytes(4, "big") + b"short"), ("bad_frame", _frame(good).getvalue() + b"x"),
                       ("not_a_jwt", _frame(b"a" * 20).getvalue()), ("not_a_jwt", _frame(f"{_b64(['list'])}.{_b64({'a': 1})}.".encode()).getvalue()),
                       # A signature of one base64url character stands for no bytes at all.
                       ("not_a_jwt", _frame(head + b"." + body + b".A").getvalue())):
        assert wrapper.offline(OFFLINE_ARGV, io.BytesIO(data)) == 1
        assert capsys.readouterr() == ("", f"{word}\n"), data[:12]
    for argv in (["offline"], ["offline", "--list", marker], ["offline", "--list", str(tmp_path / "words.txt")], [*OFFLINE_ARGV, marker],
                 [*OFFLINE_ARGV, "--host", "app.lab.test"], [*OFFLINE_ARGV, "--token", marker], ["live", "--list", "common"]):
        assert wrapper.offline(argv, _frame(good)) == 1
        assert capsys.readouterr() == ("", "bad_argument\n"), argv


def test_offline_ends_in_fault_over_a_list_that_is_not_the_pinned_one(tmp_path, monkeypatch, capsys):
    # Never "not found" of a list nobody named: a changed, emptied or missing file is Knight's own fault.
    wrapper = _offline_wrapper(tmp_path, monkeypatch)
    words, token = tmp_path / "words.txt", _signed("HS256", b"secret")
    for data in (b"", b"hunter2\n", words.read_bytes() + b"more\n"):
        words.write_bytes(data)
        assert wrapper.offline(OFFLINE_ARGV, _frame(token)) == 1
        assert capsys.readouterr() == ("", "fault\n")
    words.unlink()
    assert wrapper.offline(OFFLINE_ARGV, _frame(token)) == 1
    assert capsys.readouterr() == ("", "fault\n")


def test_the_wrappers_first_word_picks_its_mode(monkeypatch):
    from types import SimpleNamespace

    wrapper, ran = _wrapper(), []
    monkeypatch.setattr(wrapper, "offline", lambda argv, stdin: ran.append(("offline", argv)) or 0)
    monkeypatch.setattr(wrapper, "live", lambda argv, stdin: ran.append(("live", argv)) or 0)
    monkeypatch.setattr(wrapper, "sys", SimpleNamespace(stdin=SimpleNamespace(buffer=SimpleNamespace(raw=None))))
    assert wrapper.main(OFFLINE_ARGV) == 0 and wrapper.main(["live", "--attack", "alg_none"]) == 0 and wrapper.main([]) == 0
    assert [mode for mode, _ in ran] == ["offline", "live", "live"]


def test_the_build_and_the_wrapper_hold_the_word_list_to_one_hash():
    wrapper = _wrapper()
    assert wrapper.WORDS == f"{wrapper.JWT_TOOL_HOME}/jwt-common.txt"
    # The list's own SHA-256, written out here a third time: a changed list is a change to this test too.
    assert wrapper.WORDS_SHA256 == "3f41b54f032bddccbb60d04c5a80d8ece778bb9fbec72afbbfb0c5730f2ee62f"
    check = f'echo "{wrapper.WORDS_SHA256}  {wrapper.WORDS}" | /usr/bin/sha256sum -c - && '
    (run,) = [text for text in dockerfile(FOLDER).splitlines() if text.startswith("RUN ")]
    # Checked in the one RUN, after the archive is unpacked and before the shell that checks it is taken out.
    assert run.count(check) == 1 and run.index("tar -xzf") < run.index(check) < run.index("rm -f /usr/bin/sh")


def test_the_offline_profile_reaches_nothing_and_takes_the_token_the_live_profile_does():
    import yaml

    prof = yaml.safe_load((REPO / "profiles" / "identity" / "jwt_tool.offline.yaml").read_text(encoding="utf-8"))
    assert (prof["class"], prof["network"], prof["parser"], prof["seccomp"]) == ("analyze", "none", "jwt_offline_v1", "jwt_tool-offline")
    assert (prof["credential_delivery"], prof["reads_key_once"]) == ("stdin", True)
    assert prof["argv_by_profile"] == {"common": ["jwt_tool", *OFFLINE_ARGV]}
    assert not {"egress_port", "resolve_argv", "proxy", "broker"} & set(prof)
    assert prof["estimate"] == {"requests_at_least": {"common": 0}}


# "found: no" is never to read as a strong key. Each file that says what `found` means says how few words were
# tried, and says that null is no answer. Failed before: only the known-gaps.md row said a part of it.
FOUND_NO_FILES = ("src/knight/parse.py", "src/knight/parsers.py", "src/knight/run.py", "containers/jwt_tool/knight_jwt.py",
                  "profiles/identity/jwt_tool.offline.yaml", "docs/tools/identity.md", "docs/SAFETY.md",
                  "docs/decisions/0043-credential-broker.md", "docs/engineering/known-gaps.md")


@pytest.mark.parametrize("path", FOUND_NO_FILES)
def test_each_text_on_found_says_how_few_words_were_tried_and_nothing_of_the_keys_strength(path):
    text = " ".join((REPO / path).read_text(encoding="utf-8").replace("\n#", "\n").split())
    said = "means only that neither the empty key nor any of the 129 common words of that one list signs the token: it says nothing about how strong the key is"
    none = "means that no key was tried at all, since the token is not signed with HS256, HS384 or HS512"
    assert said in text and none in text.split(said, 1)[1][:200], path


def test_the_count_of_words_the_texts_name_is_one_constant():
    from knight import parse

    # The file has 130 lines and the first is empty, counted on the file of the pinned commit.
    assert _wrapper().WORDS_COUNT == parse.JWT_OFFLINE_WORDS == 129


@pytest.mark.parametrize("said", [len(OFFLINE_WORDS) - 1, len(OFFLINE_WORDS) + 1])
def test_offline_refuses_a_list_of_another_count_than_the_texts_name(tmp_path, monkeypatch, said):
    # A new list got a new hash, and every text went on saying 129.
    wrapper = _offline_wrapper(tmp_path, monkeypatch)
    monkeypatch.setattr(wrapper, "WORDS_COUNT", said)
    with pytest.raises(ValueError, match="count of words"):
        wrapper.words()
