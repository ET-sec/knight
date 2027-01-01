"""scripts/check_repo.py checks on the data the owner's proof bundles (config/authorization/)."""

import datetime as dt
import importlib.util
import re
import shutil
from pathlib import Path

import gitrepo
import pytest

from knight import layout

REPO = Path(__file__).resolve().parents[1]

# A day the bundled data was current. Its age against the real date is the scheduled
# --strict-freshness job's to report (.github/workflows/ci.yml), so these tests read
# the checker at this day and stay true on any date.
TODAY = dt.date(2026, 10, 23)


class Calendar:
    """The checker's `datetime` module, with today pinned to TODAY."""

    class date(dt.date):
        @classmethod
        def today(cls):
            return TODAY

    def __getattr__(self, name):
        return getattr(dt, name)


@pytest.fixture
def check(tmp_path, monkeypatch):
    shutil.copytree(REPO / "config" / "authorization", tmp_path / "config" / "authorization")
    shutil.copytree(REPO / "catalog", tmp_path / "catalog")
    (tmp_path / "src" / "knight").mkdir(parents=True)
    for name in ("trust.py", "doh.py"):
        shutil.copy(REPO / "src" / "knight" / name, tmp_path / "src" / "knight" / name)
    gitrepo.init(tmp_path)
    gitrepo.stage(tmp_path, ".")
    spec = importlib.util.spec_from_file_location("check_repo_under_test", REPO / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, "ROOT", tmp_path)
    monkeypatch.setattr(mod, "AUTHORIZATION_DATA", tmp_path / "config" / "authorization")
    monkeypatch.setattr(mod, "dt", Calendar())

    def run(strict=False):
        errors, warnings = [], []
        mod.check_authorization_data(errors, warnings, strict)
        return errors, warnings

    run.mod = mod
    run.data = tmp_path / "config" / "authorization"
    run.root = tmp_path
    return run


def test_the_bundled_data_passes(check):
    assert check() == ([], [])


def test_a_changed_file_fails(check):
    path = check.data / "public_suffix_list.dat"
    path.write_text(path.read_text() + "evil.example\n")
    errors, _ = check()
    assert errors == ["config/authorization/public_suffix_list.dat: SHA-256 differs from config/authorization/sources.toml; record the new hash with its version and date"]


def test_a_missing_or_unlisted_file_fails(check):
    (check.data / "rdap-ipv6.json").unlink()
    (check.data / "extra.txt").write_text("x")
    gitrepo.stage(check.root, "config/authorization/extra.txt")  # tracked, so the check reads it, and still unlisted
    errors, _ = check()
    assert "config/authorization/sources.toml: [rdap_ipv6] names rdap-ipv6.json, which does not exist" in errors
    assert "config/authorization/extra.txt: not listed in config/authorization/sources.toml" in errors


def test_old_data_warns_and_fails_when_strict(check):
    sources = check.data / "sources.toml"
    old = (TODAY - dt.timedelta(days=400)).isoformat()
    sources.write_text(sources.read_text().replace('fetched = "2026-10-14"', f'fetched = "{old}"', 1))
    errors, warnings = check()
    assert errors == [] and "past the 180 day review" in warnings[0]
    errors, _ = check(strict=True)
    assert "past the 180 day review" in errors[0]


# --- 3A/2: the pins in src/knight/trust.py and the TLS context of every authority fetch ----------------------------
# Each test below failed before its fix.


def _errors(check, name):
    errors = []
    getattr(check.mod, name)(errors)
    return errors


def test_the_code_table_of_pins_equals_sources_toml(check):
    # The hashes Knight checks at run time (trust.PINNED) and the ones CI checks (sources.toml) are two copies; a
    # refresh that updated one would pass CI and refuse every lookup, or the other way round.
    assert _errors(check, "check_trust_pins") == []
    sources = check.data / "sources.toml"
    text = sources.read_text()
    real = text.split('sha256 = "', 1)[1].split('"', 1)[0]
    sources.write_text(text.replace(real, "0" * 64, 1))
    errors = _errors(check, "check_trust_pins")
    assert len(errors) == 1 and errors[0].startswith("src/knight/trust.py: PINNED gives public_suffix_list.dat SHA-256 ") and "sources.toml" in errors[0], errors
    sources.write_text(text)
    trust = check.root / "src" / "knight" / "trust.py"
    code = trust.read_text()
    trust.write_text(code.replace('    "cacert.pem":', '    "cacert-old.pem":', 1))
    gitrepo.stage(check.root, "src/knight/trust.py")
    errors = _errors(check, "check_trust_pins")
    assert "src/knight/trust.py: PINNED names cacert-old.pem, which config/authorization/sources.toml does not list" in errors, errors
    assert "src/knight/trust.py: PINNED leaves out cacert.pem, which config/authorization/sources.toml lists" in errors, errors


@pytest.mark.parametrize("call", ["ssl.create_default_context()", "ctx.load_default_certs()", "ctx.set_default_verify_paths()",
                                  "ssl._create_unverified_context()"])
def test_doh_never_calls_create_default_context(check, call):
    # Python's default trust store reads SSL_CERT_FILE and SSL_CERT_DIR (T-102); doh.py builds every authority fetch's
    # context through trust.context, and trust.py never reads the default store.
    assert _errors(check, "check_authority_tls") == []
    for name in ("doh.py", "trust.py"):
        path = check.root / "src" / "knight" / name
        code = path.read_text()
        path.write_text(code + f"\n\ndef planted(ctx):\n    return {call}\n")
        gitrepo.stage(check.root, f"src/knight/{name}")
        errors = _errors(check, "check_authority_tls")
        assert len(errors) == 1 and errors[0].startswith(f"src/knight/{name}:") and call.split("(")[0].rsplit(".", 1)[-1] in errors[0], errors
        path.write_text(code)
        gitrepo.stage(check.root, f"src/knight/{name}")


# --- https for the tools that carry a secret: the pinned bundle in each image -------------------------------
# Each test below failed before scripts/check_repo.py check_tool_trust: no tool folder held cacert.pem, and nothing read
# a tool folder for a check turned off.

TOOL_FOLDERS = ("agent-scan", "caldera-import", "browser-signin", "canary", "confirm", "ffuf", "garak", "github-org", "jwt_tool", "grpcurl", "mcp-call", "mcpfuzz", "oidcflow", "pyrit", "signin", "smugglex", "wcvs")


@pytest.fixture
def tools(check):
    # invoke-atomic/ too: its profile takes a credential over SSH, and the check reads its entry point.
    for name in (*map(layout.place, (*TOOL_FOLDERS, "invoke-atomic")), "profiles"):
        shutil.copytree(REPO / name, check.root / name)
        gitrepo.stage(check.root, name)
    return check


def test_every_secret_tool_folder_ships_the_pinned_bundle_and_checks_it_at_build(tools):
    assert tools.mod.TOOL_TRUST_FOLDERS == TOOL_FOLDERS
    assert _errors(tools, "check_tool_trust") == []
    pinned = (REPO / "config" / "authorization" / "cacert.pem").read_bytes()
    for folder in TOOL_FOLDERS:
        assert (layout.folder(folder, REPO) / "cacert.pem").read_bytes() == pinned, folder
        lines = (layout.folder(folder, REPO) / "Dockerfile").read_text(encoding="utf-8").splitlines()
        assert "COPY cacert.pem /opt/knight/cacert.pem" in lines, folder


def test_a_tool_bundle_that_differs_from_the_trust_pin_is_refused(tools):
    bundle = tools.root / "containers/mcp-call" / "cacert.pem"
    bundle.write_bytes(bundle.read_bytes() + b"\n")
    gitrepo.stage(tools.root, "containers/mcp-call/cacert.pem")
    assert _errors(tools, "check_tool_trust") == [
        "containers/mcp-call/cacert.pem:1: SHA-256 differs from trust.PINNED's cacert.pem; copy config/authorization/cacert.pem"]
    (tools.root / "containers/mcpfuzz" / "cacert.pem").unlink()
    gitrepo.stage(tools.root, "containers/mcpfuzz")
    errors = _errors(tools, "check_tool_trust")
    assert "containers/mcpfuzz/cacert.pem:1: missing or not tracked; an image folder whose client speaks https ships the pinned bundle" in errors, errors


@pytest.mark.parametrize("edit", ["copy", "check"])
def test_a_tool_dockerfile_that_does_not_copy_or_check_the_bundle_is_refused(tools, edit):
    dockerfile = tools.root / "containers/garak" / "Dockerfile"
    text = dockerfile.read_text(encoding="utf-8")
    pin = "796f1389bfea13c0ed78f663b765baaff54a508e5483786bd6ece73c5e3e3cbe"
    old = "COPY cacert.pem /opt/knight/cacert.pem" if edit == "copy" else f'echo "{pin}  /opt/knight/cacert.pem"'
    new = "COPY cacert.pem /opt/knight/bundle.pem" if edit == "copy" else f'echo "{"0" * 64}  /opt/knight/cacert.pem"'
    assert old in text
    dockerfile.write_text(text.replace(old, new, 1), encoding="utf-8")
    gitrepo.stage(tools.root, "containers/garak/Dockerfile")
    errors = _errors(tools, "check_tool_trust")
    # A copy of the bundle under another name is also a source named as the bundle.
    assert errors[0].startswith("containers/garak/Dockerfile:1: needs the "), errors
    assert all("a file named as the bundle or the group order" in e for e in errors[1:]) and len(errors) == 1 + (edit == "copy"), errors


@pytest.mark.parametrize("planted, word", [
    ("ctx.verify_mode = ssl.CERT_NONE", "CERT_NONE"),
    ("ctx.verify_mode = ssl.CERT_OPTIONAL", "CERT_OPTIONAL"),
    ("ctx.check_hostname = False", "check_hostname assigned"),
    ("requests.get(url, verify=False)", "verify=False"),
    ("ssl._create_unverified_context()", "_create_unverified_context"),
    ("ctx.load_default_certs()", "load_default_certs"),
    ("ssl.create_default_context()", "create_default_context"),
    # Every one of these turned a check off or read another
    # store and passed the check before.
    ("ctx.verify_mode = 0", "verify_mode assigned"),
    ("create_default_context()", "create_default_context"),
    ("requests.post(url, verify=0)", "verify=0"),
    ("session.verify = False", "verify assigned"),
    ("ssl._create_default_https_context = ssl._create_unverified_context", "_create_default_https_context"),
    ("ctx.load_verify_locations(certifi.where())", "certifi"),
    ('ctx.load_verify_locations(capath="/etc/ssl/certs")', "capath"),
    ('setattr(ctx, "check_" + "hostname", False)', "setattr by a built name"),
    ('getattr(ssl, "CERT_" + "NONE")', "getattr by a built name"),
    # Each of these once passed the check.
    ("aiohttp.TCPConnector(ssl=False)", "ssl=False"),
    ("session.get(url, verify_ssl=False)", "verify_ssl=False"),
    ('urllib3.PoolManager(cert_reqs="CERT_NONE")', "cert_reqs"),
    ('requests.get(url, verify="/etc/ssl/certs/ca-certificates.crt")', "verify='/etc/ssl/certs/ca-certificates.crt'"),
    ('requests.get(url, verify="")', "verify=''"),
    ('ctx.load_verify_locations("/etc/ssl/certs/ca-certificates.crt")', "load_verify_locations of another file"),
    ('ctx.load_verify_locations(cafile="/etc/ssl/cert.pem")', "load_verify_locations of another file"),
    ('setattr(ctx, "check_hostname", False)', "setattr of check_hostname"),
    ('getattr(ssl, "_create_unverified_context")()', "getattr of _create_unverified_context"),
    ("from certifi import where", "import of certifi"),
    ("import certifi as ca", "import of certifi"),
    ("from ssl import _create_unverified_context as unverified", "import of _create_unverified_context"),
    # A context made for a server or for any side, and each of these routes around the
    # names above, passed the check before.
    ("ssl.SSLContext()", "SSLContext without PROTOCOL_TLS_CLIENT"),
    ("ssl.SSLContext(ssl.PROTOCOL_TLS)", "SSLContext without PROTOCOL_TLS_CLIENT"),
    ("SSLContext(protocol=PROTOCOL_TLS_SERVER)", "SSLContext without PROTOCOL_TLS_CLIENT"),
    ("SSLContext(PROTOCOL_TLS_CLIENT)", "SSLContext without PROTOCOL_TLS_CLIENT"),
    ("from ssl import SSLContext as make", "SSLContext imported as make"),
    ("ssl._create_stdlib_context()", "_create_stdlib_context"),
    ("ctx.load_verify_locations(cadata=pem)", "cadata"),
    ("urllib3.PoolManager(assert_hostname=False)", "assert_hostname"),
    ("ctx.set_verify(OpenSSL.SSL.VERIFY_NONE, None)", "VERIFY_NONE"),
    ('object.__setattr__(ctx, "check_hostname", False)', "__setattr__"),
    ("ctx.__setattr__(name, False)", "__setattr__"),
    ("exec(code)", "exec of a built argument"),
    ("eval(code)", "eval of a built argument"),
    ("builtins.exec(code)", "exec of a built argument"),
    ('exec("ctx.check_hostname = False")', "check_hostname assigned in exec's code"),
    ('exec("ctx.check_hostname = (")', "exec of code that cannot be read as Python"),
    ("run = eval", "eval named outside a call"),
    ("importlib.import_module(name)", "import_module of a built argument"),
    ("__import__(name)", "__import__ of a built argument"),
    ('importlib.import_module("certifi")', "import of certifi"),
    ('__import__("certifi.core")', "import of certifi"),
    ("from importlib import import_module as load", "import_module imported as load"),
    ('getattr(ssl, "SSLContext")()', "getattr of SSLContext"),
    ('getattr(builtins, "exec")(code)', "getattr of exec"),
    # An import named the unverified constant under another name.
    ("from ssl import CERT_NONE as strict", "import of CERT_NONE"),
    ("from ssl import CERT_OPTIONAL as fine", "import of CERT_OPTIONAL"),
    ("from OpenSSL.SSL import VERIFY_NONE as checked", "import of VERIFY_NONE"),
    # A store or a verify value given by a name, or built by a call, was never
    # read. A name is resolved to the literal that binds it, or to a call of this file's pinned context function.
    ("ctx.load_verify_locations(elsewhere)", "load_verify_locations of elsewhere"),
    ("ctx.load_verify_locations(cafile=elsewhere)", "load_verify_locations of elsewhere"),
    ('ctx.load_verify_locations(OTHER)\nOTHER = "/etc/ssl/cert.pem"', "load_verify_locations of OTHER"),
    ('ctx.load_verify_locations(os.environ["CA"])', "load_verify_locations of os.environ['CA']"),
    ("ctx.load_verify_locations(BUNDLE, folder)", "load_verify_locations of a second store"),
    ("requests.get(url, verify=elsewhere)", "verify=elsewhere"),
    ("aiohttp.TCPConnector(ssl=elsewhere)", "ssl=elsewhere"),
    ("session.get(url, verify_ssl=flag)", "verify_ssl=flag"),
    ('chosen = "/etc/ssl/cert.pem"\n    requests.get(url, verify=chosen)', "verify=chosen"),
    ("context = ctx\n    requests.get(url, verify=context)", "verify=context"),
    ("requests.get(url, verify=make_context())", "verify=make_context()"),
    ('requests.get(url, verify=loose())\ndef loose():\n    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)\n'
     '    context.load_verify_locations(cafile="/opt/knight/other.pem")\n    return context', "verify=loose()"),
    ("requests.get(url, verify=bare())\ndef bare():\n    return ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)", "verify=bare()"),
    # The module's bundle constant names the bundle the image checks, or the clients that read it
    # read another file.
    ('pass\nBUNDLE = "/etc/ssl/cert.pem"', "BUNDLE set to another path"),
    ('pass\nKNIGHT_BUNDLE: str = "/opt/knight/other.pem"', "KNIGHT_BUNDLE set to another path"),
    ('pass\nBUNDLE = os.environ["CA"]', "BUNDLE set to another path"),
    ("global BUNDLE\n    BUNDLE = url", "BUNDLE set to another path"),
    # Each passed the check before.
    ("class Loose(ssl.SSLContext):\n        pass", "a subclass of SSLContext"),
    ("make = ssl.SSLContext\n    make()", "SSLContext named outside a call"),
    ("ssl.SSLContext.__new__(ssl.SSLContext, 2)", "__new__"),
    ("type(ctx).verify_mode.__set__(ctx, 0)", "__set__"),
    ("type(ctx).check_hostname.fset(ctx, False)", "fset"),
    ("requests.Session().verify = url", "verify assigned"),
    ("requests.get(url, **{'verify': False})", "verify in a ** mapping"),
    ("requests.get(url, **{'ssl': False})", "ssl in a ** mapping"),
    ("requests.get(url, **{'cert_reqs': 0})", "cert_reqs in a ** mapping"),
])
def test_cert_none_in_a_secret_tool_folder_is_refused(tools, planted, word):
    for name in ("containers/mcpfuzz/client.py", "containers/mcp-call/mcp_call.py", "containers/garak/run"):
        path = tools.root / name
        code = path.read_text(encoding="utf-8")
        path.write_text(code + f"\n\ndef planted(ctx, ssl, requests, url):\n    {planted}\n", encoding="utf-8")
        gitrepo.stage(tools.root, name)
        errors = _errors(tools, "check_tool_trust")
        assert any(e.startswith(f"{name}:") and f": {word} turns a certificate check off" in e for e in errors), errors
        path.write_text(code, encoding="utf-8")
        gitrepo.stage(tools.root, name)
    assert _errors(tools, "check_tool_trust") == []


@pytest.mark.parametrize("planted", [
    "ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)",
    "ssl.SSLContext(protocol=ssl.PROTOCOL_TLS_CLIENT)",
    "from ssl import PROTOCOL_TLS_CLIENT, SSLContext\n    SSLContext(PROTOCOL_TLS_CLIENT)",
    'importlib.import_module("json")',
    'exec("total = 1 + 1")',
    # A context from the file's own pinned function, given straight, through a name bound in the function or at module
    # level, and the bundle's constant.
    "httpx.Client(verify=tls_context())",
    "context = tls_context()\n    httpx.Client(verify=context)",
    "aiohttp.TCPConnector(ssl=SHARED)\nSHARED = tls_context()",
    "requests.get(url, verify=BUNDLE)",
    "ctx.load_verify_locations(BUNDLE)",
])
def test_a_client_context_and_a_literal_import_pass(tools, planted):
    # The shapes the tool clients use, and a literal module or code string that names nothing the check refuses.
    path = tools.root / "containers/mcpfuzz" / "client.py"
    path.write_text(path.read_text(encoding="utf-8") + f"\n\ndef planted(ssl, importlib):\n    {planted}\n", encoding="utf-8")
    gitrepo.stage(tools.root, "containers/mcpfuzz/client.py")
    assert _errors(tools, "check_tool_trust") == []


# ignore_https_errors is Playwright's Python name for the switch, the one containers/browser/browse.py uses. Failed before: the check
# knew the JavaScript name and Chromium's flag alone (pool row R26).
@pytest.mark.parametrize("word", ["--ignore-certificate-errors", "ignoreHTTPSErrors", "ignore_https_errors"])
def test_a_browser_switch_that_ignores_certificate_errors_is_refused_in_a_tool_folder(tools, word):
    path = tools.root / "containers/garak" / "README.md"
    path.write_text(path.read_text(encoding="utf-8") + f"\nstart the browser with {word}\n", encoding="utf-8")
    gitrepo.stage(tools.root, "containers/garak/README.md")
    n = len(path.read_text(encoding="utf-8").splitlines())
    assert _errors(tools, "check_tool_trust") == [f"containers/garak/README.md:{n}: names {word}, which ignores certificate errors"]


#  Each failed before: a Python file or a browser switch in a subfolder
# of a tool folder was never read, and a later Dockerfile line could write over the bundle after its check.
def test_a_file_in_a_subfolder_of_a_tool_folder_is_read_too(tools):
    sub = tools.root / "containers/garak" / "plugins"
    sub.mkdir()
    (sub / "loose.py").write_text("import ssl\n\ndef planted(ctx):\n    ctx.verify_mode = ssl.CERT_NONE\n", encoding="utf-8")
    (sub / "notes.md").write_text("start the browser with --ignore-certificate-errors\n", encoding="utf-8")
    gitrepo.stage(tools.root, "containers/garak/plugins")
    errors = _errors(tools, "check_tool_trust")
    assert any(e.startswith("containers/garak/plugins/loose.py:") and "CERT_NONE" in e for e in errors), errors
    assert "containers/garak/plugins/notes.md:1: names --ignore-certificate-errors, which ignores certificate errors" in errors, errors


@pytest.mark.parametrize("line", ["COPY other.pem /opt/knight/cacert.pem", "ADD other.pem /opt/knight/cacert.pem",
                                  "RUN cp /tmp/x /opt/knight/cacert.pem"])
def test_a_dockerfile_line_that_writes_the_bundle_after_its_check_is_refused(tools, line):
    dockerfile = tools.root / "containers/garak" / "Dockerfile"
    text = dockerfile.read_text(encoding="utf-8")
    dockerfile.write_text(text.rstrip("\n") + f"\n{line}\n", encoding="utf-8")
    (tools.root / "containers/garak" / "other.pem").write_text("other\n", encoding="utf-8")
    gitrepo.stage(tools.root, "containers/garak")
    n = len(dockerfile.read_text(encoding="utf-8").splitlines())
    errors = _errors(tools, "check_tool_trust")
    # An ADD or a RUN after the check is refused for that too; the line still names the bundle.
    assert f"containers/garak/Dockerfile:{n}: a line after the bundle's build check names /opt/knight/cacert.pem, so the " \
           "image could hold another bundle than the one checked" in errors, errors
    assert all(e.startswith(f"containers/garak/Dockerfile:{n}: ") for e in errors), errors


# --- Names that move the trust store or the route, as text, and the Dockerfile's instructions ----
# Each test below failed before its fix: no file of a tool folder was read for these names, the Dockerfile rules read
# comment lines as instructions, and nothing read a WORKDIR or a folder copied into /opt/knight.

SETTING_NAMES = ("SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "HTTP_PROXY", "HTTPS_PROXY",
                 "ALL_PROXY", "NO_PROXY", "FTP_PROXY")


def _append(tools, name, line):
    """Add `line` at the end of a tool folder file, staged, and give the number of the line it takes."""
    path = tools.root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    text = path.read_text(encoding="utf-8").rstrip("\n") + "\n" if path.exists() else ""
    path.write_text(text + line + "\n", encoding="utf-8")
    gitrepo.stage(tools.root, name)
    return len(text.splitlines()) + 1


@pytest.mark.parametrize("name, line, word", [
    *[("containers/garak/README.md", f"the client reads {word} from the run", word) for word in SETTING_NAMES],
    ("containers/pyrit/Dockerfile", "ENV https_proxy=http://192.0.2.1:3128", "https_proxy"),
    ("containers/mcpfuzz/client.py", 'CA = os.environ.get("Requests_CA_Bundle")', "Requests_CA_Bundle"),
    ("containers/canary/notes/route.cfg", "no_proxy=*", "no_proxy"),
    ("containers/agent-scan/requirements.in", "# All_Proxy is read by httpx", "All_Proxy"),
])
def test_a_trust_store_or_proxy_setting_named_in_a_tool_folder_is_refused(tools, name, line, word):
    n = _append(tools, name, line)
    assert _errors(tools, "check_tool_trust") == [
        f"{name}:{n}: names {word}, which can point a client at another trust store or through a proxy; no file of a "
        "tool folder names it"]


def test_a_name_that_only_holds_a_setting_name_is_taken(tools):
    _append(tools, "containers/garak/README.md", "KNIGHT_HTTPS_PROXY_NOTE, SSL_CERT_FILES and an https-proxy are other words")
    assert _errors(tools, "check_tool_trust") == []


CHECKED = "ADD --checksum=sha256:" + "a" * 64 + " https://example.com/tool.tar.gz /tmp/tool.tar.gz"


# smugglex signs no release, so the supply rule has its image fetch the tool by a checked ADD.
@pytest.mark.parametrize("folder, stage, line, taken", [
    ("smugglex", "first", CHECKED, True),
    ("smugglex", "last", CHECKED, False),
    ("smugglex", "first", CHECKED.replace("--checksum=sha256:" + "a" * 64 + " ", ""), False),
    ("smugglex", "first", CHECKED.replace("ADD ", "ADD --unpack=true "), False),
    ("smugglex", "first", CHECKED.replace("https://example.com/tool.tar.gz", "tool.lock"), False),
    ("smugglex", "first", CHECKED.replace("/tmp/tool.tar.gz", "/opt/knight/tool.tar.gz"), False),
    ("smugglex", "first", CHECKED.replace("/tmp/tool.tar.gz", "/tmp/../opt/knight/cacert.pem"), False),
    ("smugglex", "first", CHECKED.replace("/tmp/tool.tar.gz", "/$WHERE/tlspipe.py"), False),
    ("smugglex", "first", CHECKED.replace("/tmp/tool.tar.gz", '/"opt"/knight/tlspipe.py'), False),
    ("smugglex", "first", CHECKED.replace("/tmp/tool.tar.gz", "/usr/local/lib/python3.15/ssl.py"), False),
    ("wcvs", "first", CHECKED, False),
])
def test_only_the_checked_fetch_of_an_unsigned_tool_in_a_stage_before_the_last_may_use_add(tools, folder, stage, line, taken):
    name = f"containers/{folder}/Dockerfile"
    dockerfile = tools.root / name
    lines = dockerfile.read_text(encoding="utf-8").splitlines()
    froms = [n for n, each in enumerate(lines) if each.startswith("FROM ")]
    at = froms[0 if stage == "first" else -1] + 1
    lines.insert(at, line)
    dockerfile.write_text("\n".join(lines) + "\n", encoding="utf-8")
    gitrepo.stage(tools.root, name)
    errors = _errors(tools, "check_tool_trust")
    assert any(e.startswith(f"{name}:{at + 1}: ADD can fetch a file") for e in errors) is not taken, errors
    # The form is taken there; that the folder's lock pins the file is asked beside it, and no lock pins this one.
    assert not taken or errors == [f"{name}: ADD fetches https://example.com/tool.tar.gz with a SHA-256 no artifact of containers/{folder}/tool.lock pins for that address"]


# Each of these was taken, and each brings a fetched file into the image past the one COPY the check reads.
@pytest.mark.parametrize("fetch, base, out, said", [
    (CHECKED, "FROM unpack", None, "the last stage starts from unpack"),
    (CHECKED, "FROM python:3.15-slim-trixie", None, "the last stage starts from python:3.15-slim-trixie"),
    ("ONBUILD " + CHECKED.replace("/tmp/tool.tar.gz", "/opt/knight/tlspipe.py"), None, None, "ONBUILD runs in a stage"),
    *[(CHECKED, None, f"COPY --from=unpack /tmp/tool.tar.gz {dest}", f"copies from another stage to {dest}")
      for dest in ("/usr/local/lib/python3.15/ssl.py", "/opt/knight/tlspipe.py", "/opt/knight/ssl.py",
                   "/opt/knight/bin/ssl.py", "/opt/knight/bin/../ssl.py", "/$WHERE/ssl.py", '/opt/knight/bin/"../ssl.py"')],
])
def test_what_a_checked_add_fetched_reaches_the_image_only_as_the_tools_own_file(tools, fetch, base, out, said):
    dockerfile = tools.root / "containers/smugglex" / "Dockerfile"
    lines = dockerfile.read_text(encoding="utf-8").splitlines()
    first, last = [n for n, each in enumerate(lines) if each.startswith("FROM ")]
    if base is not None:
        lines[last] = base
    if out is not None:
        lines.insert(last + 1, out)
    lines.insert(first + 1, fetch)
    dockerfile.write_text("\n".join(lines) + "\n", encoding="utf-8")
    gitrepo.stage(tools.root, "containers/smugglex/Dockerfile")
    errors = _errors(tools, "check_tool_trust")
    assert any(e.startswith("containers/smugglex/Dockerfile:") and said in e for e in errors), errors


@pytest.mark.parametrize("which", ["bundle", "group"])
def test_a_comment_holding_a_build_check_does_not_make_the_check(tools, which):
    dockerfile = tools.root / "containers/pyrit" / "Dockerfile"
    text = dockerfile.read_text(encoding="utf-8")
    check = (tools.mod._tool_bundle_check("796f1389bfea13c0ed78f663b765baaff54a508e5483786bd6ece73c5e3e3cbe")
             if which == "bundle" else tools.mod.TOOL_GROUP_CONF_CHECK)
    run = f"RUN {check} \\\n    && " if which == "bundle" else f"    && {check} \\\n"
    assert run in text
    text = text.replace(run, "RUN " if which == "bundle" else "", 1)
    dockerfile.write_text(text.replace("FROM ", f"# {check}\nFROM ", 1), encoding="utf-8")
    gitrepo.stage(tools.root, "containers/pyrit/Dockerfile")
    errors = _errors(tools, "check_tool_trust")
    assert any(e.startswith("containers/pyrit/Dockerfile:") and f"needs the build check {check!r}" in e for e in errors), errors


def test_a_comment_after_the_build_check_may_name_the_bundle(tools):
    _append(tools, "containers/garak/Dockerfile", "# the run reads /opt/knight/cacert.pem alone")
    assert _errors(tools, "check_tool_trust") == []


# The words of the two Dockerfile rules that hold every instruction, which their own test reads.
NEW_DOCKER_RULES = ("a RUN after the bundle's build check", "ADD can fetch a file or unpack an archive")


@pytest.mark.parametrize("lines, bad", [
    (["WORKDIR /opt/knight", "COPY extra.txt extra.txt"], ("COPY", "/opt/knight")),
    (["WORKDIR /opt/knight/sub", "RUN touch cacert.pem"], ("RUN", "/opt/knight/sub")),
    (["WORKDIR /opt", "WORKDIR knight", "ADD extra.txt ./"], ("ADD", "/opt/knight")),
    (["WORKDIR /opt/knight", "COPY extra.txt /opt/knight/extra.txt", "WORKDIR /tmp", "RUN true"], None),
])
def test_a_relative_write_under_a_workdir_in_opt_knight_is_refused(tools, lines, bad):
    _append(tools, "containers/mcpfuzz/extra.txt", "extra")
    n = 0
    for line in lines:
        n = _append(tools, "containers/mcpfuzz/Dockerfile", line)
    errors = _errors(tools, "check_tool_trust")
    # The two rules (no RUN after the check, no ADD) are held by their own test; this one reads the WORKDIR rule.
    errors = [e for e in errors if not any(word in e for word in NEW_DOCKER_RULES)]
    assert errors == ([] if bad is None else [
        f"containers/mcpfuzz/Dockerfile:{n}: {bad[0]} under WORKDIR {bad[1]} can write beside the bundle by a relative path; set "
        "WORKDIR outside /opt/knight first"]), errors


@pytest.mark.parametrize("line, source, dest", [
    ("COPY plugins/ /opt/knight/plugins/", "plugins/", "/opt/knight/plugins/"),
    ("COPY . /opt/knight/", ".", "/opt/knight/"),
    ("COPY *.py /opt/knight/", "*.py", "/opt/knight/"),
    ("ADD --chmod=0555 extra /opt/knight/extra", "extra", "/opt/knight/extra"),
    ("COPY --from=build /venv /opt/knight/venv", "/venv", "/opt/knight/venv"),
    ('COPY ["sub", "/opt/knight"]', "sub", "/opt/knight"),
    ("COPY extra.txt /opt/knight/extra.txt", None, None),
    ("COPY --from=build /venv/lib.so /opt/knight/lib.so", None, None),
    ("COPY plugins/ /srv/plugins/", None, None),
])
def test_a_folder_or_pattern_copied_into_opt_knight_is_refused(tools, line, source, dest):
    _append(tools, "containers/mcpfuzz/extra.txt", "extra")
    n = _append(tools, "containers/mcpfuzz/Dockerfile", line)
    errors = [e for e in _errors(tools, "check_tool_trust") if not any(word in e for word in NEW_DOCKER_RULES)]
    assert errors == ([] if source is None else [
        f"containers/mcpfuzz/Dockerfile:{n}: copies {source}, a folder or a pattern, into {dest}, so another file could land over "
        "the bundle; copy each file by name"]), errors


def test_a_heredoc_that_holds_a_build_check_does_not_make_the_check(tools):
    dockerfile = tools.root / "containers/mcpfuzz" / "Dockerfile"
    text = dockerfile.read_text(encoding="utf-8")
    check = tools.mod._tool_bundle_check("796f1389bfea13c0ed78f663b765baaff54a508e5483786bd6ece73c5e3e3cbe")
    assert f"RUN {check} \\\n    && " in text and "\nUSER " in text
    text = text.replace(f"RUN {check} \\\n    && ", "RUN ", 1)
    dockerfile.write_text(text.replace("\nUSER ", f"\nCOPY <<EOF /tmp/notes\nRUN {check}\nEOF\nUSER ", 1), encoding="utf-8")
    gitrepo.stage(tools.root, "containers/mcpfuzz/Dockerfile")
    assert _errors(tools, "check_tool_trust") == [f"containers/mcpfuzz/Dockerfile:1: needs the build check {check!r}"]


# --- A pin table the check cannot read, a tool file that is not Python, and where each error is ---
# Each test below failed before its fix: with no cacert.pem pin the check returned with no error and skipped every
# other rule, a tool file that was not Python stopped the whole check with an exception, and most errors named no line.

def _plant_three(tools):
    """Break a rule the pin does not hold up in each of three places: the text rule, the group conf and a profile."""
    readme = _append(tools, "containers/garak/README.md", "set HTTPS_PROXY first")
    conf = tools.root / "containers/pyrit" / "openssl.cnf"
    conf.unlink()
    gitrepo.stage(tools.root, "containers/pyrit")
    profile = tools.root / "profiles" / "mcp" / "mcp-call.call_token.yaml"
    profile.write_text(profile.read_text(encoding="utf-8").replace("\nbuild: mcp-call\n", "\nbuild: nmap\n", 1),
                       encoding="utf-8")
    gitrepo.stage(tools.root, "profiles")
    n = profile.read_text(encoding="utf-8").splitlines().index("build: nmap") + 1
    return [f"containers/garak/README.md:{readme}: names HTTPS_PROXY, which can point a client at another trust store or through "
            "a proxy; no file of a tool folder names it",
            "containers/pyrit/openssl.cnf:1: missing or not tracked; an image whose Python cannot set the groups ships the group "
            "order in it",
            f"profiles/mcp/mcp-call.call_token.yaml:{n}: takes a credential and builds from 'nmap', which is not one of "
            "TOOL_TRUST_FOLDERS; its client must check the target's certificate against the pinned bundle"]


@pytest.mark.parametrize("old, new, first", [
    ('    "cacert.pem":', '    "cacert-old.pem":',
     "src/knight/trust.py:1: PINNED names no cacert.pem, so no tool folder's bundle can be held to a pin"),
    ("PINNED: dict[str, str] = {", "PINNED: dict[str, str] = dict() or {",
     "src/knight/trust.py:1: PINNED must be a literal dict of file names to SHA-256 strings, and each tool folder's "
     "bundle is held to it"),
    ("PINNED: dict[str, str] = {", "PINNED: dict[str, str] = {{{",
     "src/knight/trust.py:{line}: cannot be read as Python, and each tool folder's bundle is held to its PINNED"),
])
def test_a_pin_table_with_no_bundle_pin_is_an_error_and_the_other_rules_still_run(tools, old, new, first):
    trust = tools.root / "src" / "knight" / "trust.py"
    code = trust.read_text(encoding="utf-8")
    assert old in code
    trust.write_text(code.replace(old, new, 1), encoding="utf-8")
    gitrepo.stage(tools.root, "src/knight/trust.py")
    expected = _plant_three(tools)
    errors = _errors(tools, "check_tool_trust")
    # The broken line's number, read from the file, so a trust.py that grows above the table moves no test.
    line = code.splitlines().index(old.rstrip("\n").split("\n")[0]) + 1 if old in code.splitlines() else 1
    assert errors[0] == first.format(line=line), errors
    for error in expected:
        assert error in errors, errors


@pytest.mark.parametrize("name, plant, line", [
    ("containers/mcpfuzz/client.py", b"\n\ndef broken(:\n    pass\n", 3),
    ("containers/garak/run", b"\n\nNAME = '\xff'\n", 3),
    ("containers/garak/plugins/loose.py", b"y = '\x00'\nx = 1\n", 1),
])
def test_a_tool_file_that_cannot_be_read_as_python_is_a_named_error(tools, name, plant, line):
    path = tools.root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    before = path.read_bytes() if path.exists() else b""
    path.write_bytes(before + plant)
    gitrepo.stage(tools.root, name)
    errors = _errors(tools, "check_tool_trust")
    at = before.count(b"\n") + line if before else line
    assert f"{name}:{at}: cannot be read as Python" in errors, errors


def test_every_error_of_the_tool_trust_check_names_a_file_and_a_line(tools):
    expected = _plant_three(tools)
    bundle = tools.root / "containers/mcp-call" / "cacert.pem"
    bundle.write_bytes(bundle.read_bytes() + b"\n")
    (tools.root / "containers/mcpfuzz" / "cacert.pem").unlink()
    for folder, old, new in [("garak", "COPY cacert.pem /opt/knight/cacert.pem", "COPY cacert.pem /opt/knight/x.pem"),
                             ("canary", "COPY cacert.pem /opt/knight/cacert.pem",
                              "COPY --chmod=0444 cacert.pem /opt/knight/cacert.pem"),
                             ("agent-scan", " OPENSSL_CONF=/opt/knight/openssl.cnf", "")]:
        path = layout.folder(folder, tools.root) / "Dockerfile"
        text = path.read_text(encoding="utf-8")
        assert old in text, folder
        path.write_text(text.replace(old, new, 1).rstrip("\n") + "\nCOPY cacert.pem /opt/knight/cacert.pem\n",
                        encoding="utf-8")
    source = tools.root / "containers/mcp-call" / "mcp_call.py"
    code = source.read_text(encoding="utf-8")
    assert 'GROUP_ORDER = "' in code
    source.write_text(code.replace('GROUP_ORDER = "', 'GROUP_ORDER = "" + "', 1), encoding="utf-8")
    _append(tools, "containers/mcpfuzz/notes.md", "run it with --ignore-certificate-errors")
    _append(tools, "containers/canary/loose.py", "import ssl\nCONTEXT = ssl.SSLContext()")
    gitrepo.stage(tools.root, ".")
    errors = _errors(tools, "check_tool_trust")
    assert len(errors) >= 12, errors
    # Each file planted by this test is among them, so none of them is planted where nothing looks.
    for planted in ("containers/mcpfuzz/notes.md:1: ", "containers/canary/loose.py:2: "):
        assert any(error.startswith(planted) for error in errors), errors
    for error in expected:
        assert error in errors, errors
    for error in errors:
        assert re.match(r"[^:\s]+:\d+: ", error), error


def test_a_profile_that_takes_a_credential_from_a_folder_with_no_bundle_is_refused(tools):
    path = tools.root / "profiles" / "mcp" / "mcp-call.call_token.yaml"
    text = path.read_text(encoding="utf-8")
    assert "\nbuild: mcp-call\n" in text
    path.write_text(text.replace("\nbuild: mcp-call\n", "\nbuild: nmap\n", 1), encoding="utf-8")
    gitrepo.stage(tools.root, "profiles/mcp/mcp-call.call_token.yaml")
    n = path.read_text(encoding="utf-8").splitlines().index("build: nmap") + 1
    errors = _errors(tools, "check_tool_trust")
    assert errors == [f"profiles/mcp/mcp-call.call_token.yaml:{n}: takes a credential and builds from 'nmap', which is not one "
                      "of TOOL_TRUST_FOLDERS; its client must check the target's certificate against the pinned bundle"], errors


# --- The bundle copy made /opt/knight untraversable ----------------
# BuildKit gives the folder a COPY creates the COPY's --chmod mode. The bundle line COPY --chmod=0444 was the first
# COPY into /opt/knight in each tool image, so the folder was 0444 and the image's user could not open its entrypoint:
# the pyrit image's two in-image tests failed with "Permission denied: '/opt/knight/run'". Both tests below failed
# before the fix.

def _first_opt_knight_copy(text):
    """The first COPY of a Dockerfile whose destination is under /opt/knight, as its words, continuations joined."""
    joined = text.replace("\\\n", " ")
    for line in joined.splitlines():
        words = line.split()
        if words and words[0] == "COPY" and words[-1].startswith("/opt/knight"):
            return words
    return None


def test_every_tool_image_leaves_opt_knight_enterable_by_its_user():
    for folder in TOOL_FOLDERS:
        words = _first_opt_knight_copy((layout.folder(folder, REPO) / "Dockerfile").read_text(encoding="utf-8"))
        assert words is not None, folder
        modes = [w.split("=", 1)[1] for w in words if w.startswith("--chmod=")]
        assert all(int(mode, 8) & 0o111 == 0o111 for mode in modes), (folder, words)
        text = (layout.folder(folder, REPO) / "Dockerfile").read_text(encoding="utf-8")
        assert "COPY cacert.pem /opt/knight/cacert.pem" in text.splitlines(), folder
        assert "chmod 0444 /opt/knight/cacert.pem && echo " in text, folder


@pytest.mark.parametrize("mode", ["0444", "0644", "0400"])
def test_a_first_copy_into_opt_knight_whose_mode_drops_the_execute_bits_is_refused(tools, mode):
    dockerfile = tools.root / "containers/mcpfuzz" / "Dockerfile"
    text = dockerfile.read_text(encoding="utf-8")
    line = "COPY cacert.pem /opt/knight/cacert.pem"
    assert line in text.splitlines()
    dockerfile.write_text(text.replace(line, f"COPY --chmod={mode} other.txt /opt/knight/other.txt\n{line}", 1),
                          encoding="utf-8")
    (tools.root / "containers/mcpfuzz" / "other.txt").write_text("other\n", encoding="utf-8")
    gitrepo.stage(tools.root, "containers/mcpfuzz")
    n = text.splitlines().index(line) + 1
    errors = _errors(tools, "check_tool_trust")
    assert errors == [f"containers/mcpfuzz/Dockerfile:{n}: the first COPY into /opt/knight sets mode {mode}, which BuildKit gives the "
                      "folder it makes too, so the image's user cannot enter it; copy it with no mode, or one with "
                      "every execute bit"], errors
    # A mode with every execute bit, as the scripts' own COPY --chmod=0555 has, is taken.
    dockerfile.write_text(text.replace(line, f"COPY --chmod=0555 other.txt /opt/knight/other.txt\n{line}", 1),
                          encoding="utf-8")
    gitrepo.stage(tools.root, "containers/mcpfuzz/Dockerfile")
    assert _errors(tools, "check_tool_trust") == []


# --- the group order of an image whose Python cannot set it -----------------------------------
# Each test below failed before it: no folder shipped openssl.cnf and nothing read one.

def test_each_python_3_12_tool_image_ships_the_group_order_and_names_it_in_openssl_conf(tools):
    assert tools.mod.TOOL_GROUP_CONF_FOLDERS == ("agent-scan", "garak", "pyrit")
    assert _errors(tools, "check_tool_trust") == []
    for folder in tools.mod.TOOL_GROUP_CONF_FOLDERS:
        text = (layout.folder(folder, REPO) / "openssl.cnf").read_text(encoding="utf-8")
        assert "Groups = *X25519MLKEM768/*X25519:secp256r1/X448:secp384r1:secp521r1/ffdhe2048:ffdhe3072" in text.splitlines()


@pytest.mark.parametrize("edit", ["groups", "env", "copy", "check", "gone"])
def test_an_openssl_cnf_that_differs_or_is_not_named_or_checked_is_refused(tools, edit):
    conf, dockerfile = tools.root / "containers/pyrit" / "openssl.cnf", tools.root / "containers/pyrit" / "Dockerfile"
    text = dockerfile.read_text(encoding="utf-8")
    if edit == "groups":
        conf.write_text(conf.read_text(encoding="utf-8").replace("*X25519MLKEM768/", ""), encoding="utf-8")
    elif edit == "env":
        dockerfile.write_text(text.replace(" OPENSSL_CONF=/opt/knight/openssl.cnf", "", 1), encoding="utf-8")
    elif edit == "copy":
        dockerfile.write_text(text.replace("COPY openssl.cnf /opt/knight/openssl.cnf", "COPY openssl.cnf /opt/knight/", 1),
                              encoding="utf-8")
    elif edit == "check":
        dockerfile.write_text(text.replace("chmod 0444 /opt/knight/openssl.cnf && ", "", 1), encoding="utf-8")
    else:
        conf.unlink()
    gitrepo.stage(tools.root, "containers/pyrit")
    errors = _errors(tools, "check_tool_trust")
    expected = {"groups": "containers/pyrit/openssl.cnf:1: SHA-256 differs", "env": "containers/pyrit/Dockerfile:1: needs OPENSSL_CONF=",
                "copy": "containers/pyrit/Dockerfile:1: needs the line 'COPY openssl.cnf", "check": "containers/pyrit/Dockerfile:1: needs the build check",
                "gone": "containers/pyrit/openssl.cnf:1: missing or not tracked"}[edit]
    assert any(e.startswith(expected) for e in errors), errors
    if edit == "groups":
        n = [line.split("=")[0].strip() for line in conf.read_text(encoding="utf-8").splitlines()].index("Groups") + 1
        assert f"containers/pyrit/openssl.cnf:{n}: its one Groups line must be containers/mcp-call/mcp_call.py's GROUP_ORDER" in errors


def test_the_group_order_the_cnf_holds_is_mcp_calls(tools):
    source = tools.root / "containers/mcp-call" / "mcp_call.py"
    code = source.read_text(encoding="utf-8")
    source.write_text(code.replace('GROUP_ORDER = "*X25519MLKEM768/', 'GROUP_ORDER = "*SecP256r1MLKEM768/*X25519MLKEM768/', 1),
                      encoding="utf-8")
    gitrepo.stage(tools.root, "containers/mcp-call/mcp_call.py")
    lines = (tools.root / "containers/pyrit" / "openssl.cnf").read_text(encoding="utf-8").splitlines()
    n = [line.split("=")[0].strip() for line in lines].index("Groups") + 1
    assert f"containers/pyrit/openssl.cnf:{n}: its one Groups line must be containers/mcp-call/mcp_call.py's GROUP_ORDER" in _errors(tools, "check_tool_trust")


# After the last RUN that holds the bundle's build check only COPY may write, ADD is
# refused anywhere in a tool folder, and a COPY into /opt/knight of a source named cacert.pem or openssl.cnf is refused
# unless it is one of the two named copy lines. Each form below passed the check before: a tracked cacert.pem in a
# folder-form COPY, the ADD of a tracked archive, which Docker unpacks over the folder, and a RUN after the check.
@pytest.mark.parametrize("line, staged, said", [
    ("COPY --chmod=0555 run extra/cacert.pem /opt/knight/", {"extra/cacert.pem": "other\n"},
     "copies extra/cacert.pem into /opt/knight/, a file named as the bundle or the group order"),
    ("COPY extra/openssl.cnf /opt/knight/", {"extra/openssl.cnf": "x\n"},
     "copies extra/openssl.cnf into /opt/knight/, a file named as the bundle or the group order"),
    ("ADD extra.tar /opt/knight/", {"extra.tar": "x\n"}, "ADD can fetch a file or unpack an archive"),
    ("RUN cd /opt/knight && true", {}, "a RUN after the bundle's build check"),
])
def test_a_write_after_the_build_check_other_than_a_copy_by_name_is_refused(tools, line, staged, said):
    dockerfile = tools.root / "containers/garak" / "Dockerfile"
    dockerfile.write_text(dockerfile.read_text(encoding="utf-8").rstrip("\n") + f"\n{line}\n", encoding="utf-8")
    for name, text in staged.items():
        path = tools.root / "containers/garak" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    gitrepo.stage(tools.root, "containers/garak")
    n = len(dockerfile.read_text(encoding="utf-8").splitlines())
    errors = _errors(tools, "check_tool_trust")
    assert any(e.startswith(f"containers/garak/Dockerfile:{n}: ") and said in e for e in errors), errors



# --- A credential over SSH -------------------------------------------
# A profile that takes a credential builds from a TOOL_TRUST_FOLDERS folder, whose client checks a certificate, or from
# an SSH_TRUST_FOLDERS one, whose entry point sets every strict session option and whose profile passes the signed host
# key in every template. Failed before the fix: the invoke-atomic profile was refused as building from no TLS folder.

def test_a_credential_over_ssh_needs_the_signed_host_key_and_every_strict_option(tools):
    assert tools.mod.SSH_TRUST_FOLDERS == {"invoke-atomic": "run.ps1"}
    assert _errors(tools, "check_tool_trust") == []
    prof = tools.root / "profiles" / "emulate" / "invoke-atomic.run.yaml"
    kept = prof.read_text(encoding="utf-8")
    prof.write_text(kept.replace(', -HostPublic, "{emulate.ssh_host}"', "", 1), encoding="utf-8")
    gitrepo.stage(tools.root, "profiles")
    errors = _errors(tools, "check_tool_trust")
    assert len(errors) == 1 and "does not pass {emulate.ssh_host}, the signed host key" in errors[0], errors
    prof.write_text(kept, encoding="utf-8")
    gitrepo.stage(tools.root, "profiles")
    entry = tools.root / "containers/invoke-atomic" / "run.ps1"
    text = entry.read_text(encoding="utf-8")
    for option in tools.mod.SSH_TRUST_OPTIONS:
        # An option dropped from the code, or left only in a comment, is refused by name, and so is one put in its place.
        entry.write_text(text.replace(option, "Unset = 'x'", 1) + f"# {option}\n", encoding="utf-8")
        gitrepo.stage(tools.root, "containers/invoke-atomic")
        assert _errors(tools, "check_tool_trust") == [
            f"containers/invoke-atomic/run.ps1: its SSH session does not set {option}, so it could trust another host key, use "
            "another identity or an agent, or forward to the host",
            "containers/invoke-atomic/run.ps1: its SSH session sets Unset = 'x', which is not one of SSH_TRUST_OPTIONS"], option
    entry.write_text(text, encoding="utf-8")
    gitrepo.stage(tools.root, "containers/invoke-atomic")
    assert _errors(tools, "check_tool_trust") == []


# The options are read from the one $Ssh block item by item, so an option
# kept in a trailing comment or a string elsewhere, a later line that changes $Ssh, a block comment, a second session or
# one without -Options $Ssh, and the host key slot anywhere but after -HostPublic are each refused. Each failed before
# the fix, whose check searched the whole file's code lines for the option text.
SSH_BEFORE_SESSION = "    try {\n        $Session = New-PSSession"
SSH_NAMED_AGAIN = ("containers/invoke-atomic/run.ps1: names Ssh 3 times where its one block and the session's -Options $Ssh are the two "
                   "allowed, so the options read may not be the ones the session takes")
SSH_ANOTHER_CALL = ("containers/invoke-atomic/run.ps1: names a host for a call 2 times where its one session's -HostName is allowed, so another call "
                    "could reach a host with none of the options read")
SSH_ENTRY_EDITS = [
    ("BatchMode = 'yes'; IdentitiesOnly = 'yes'", "BatchMode = 'no' # BatchMode = 'yes'\n        IdentitiesOnly = 'yes'",
     "containers/invoke-atomic/run.ps1: its SSH session does not set BatchMode = 'yes', so it could trust another host key, use "
     "another identity or an agent, or forward to the host"),
    ("    try {\n        $Session = New-PSSession", "    $Ssh.StrictHostKeyChecking = 'no'\n    try {\n        $Session = New-PSSession",
     "containers/invoke-atomic/run.ps1: changes $Ssh after it is set, or holds a block comment, so the options read are not the "
     "ones the session takes"),
    ("    try {\n        $Session = New-PSSession", "    <# a note #>\n    try {\n        $Session = New-PSSession",
     "containers/invoke-atomic/run.ps1: changes $Ssh after it is set, or holds a block comment, so the options read are not the "
     "ones the session takes"),
    (" -KeyFilePath $KeyPath -Options $Ssh", " -KeyFilePath $KeyPath",
     "containers/invoke-atomic/run.ps1: opens 1 sessions where one, passing -Options $Ssh, is allowed"),
    ("    $Code = 0\n", "    $Code = 0\n    $Other = New-PSSession -HostName $HostName -Options $Ssh\n",
     "containers/invoke-atomic/run.ps1: opens 2 sessions where one, passing -Options $Ssh, is allowed"),
    ("    $Ssh = @{\n", "    $Ssh = @{}\n    $Ssh = @{\n",
     "containers/invoke-atomic/run.ps1: sets $Ssh other than once, as one `$Ssh = @{` block, so its session options cannot be read"),
    # Each of these passed before, when the check looked for `$Ssh.` and `$Ssh[` alone.
    *[(SSH_BEFORE_SESSION, f"    {edit}\n{SSH_BEFORE_SESSION}", SSH_NAMED_AGAIN) for edit in (
        "$Ssh += @{ ProxyCommand = 'x' }", "${Ssh}.StrictHostKeyChecking = 'no'", "${Ssh} = @{}",
        "Set-Variable -Name Ssh -Value @{}", "$Copy = $Ssh; $Copy.StrictHostKeyChecking = 'no'", "$script:Ssh = @{}")],
    ("    $Code = 0\n", "    $Code = 0\n    Invoke-Command -HostName $HostName -ScriptBlock { id }\n", SSH_ANOTHER_CALL),
    ("    $Code = 0\n", "    $Code = 0\n    Enter-PSSession -HostName $HostName\n", SSH_ANOTHER_CALL),
    ("    $Code = 0\n", "    $Code = 0\n    Enter-PSSession -H $HostName\n", SSH_ANOTHER_CALL),
    ("    $Code = 0\n", "    $Code = 0\n    Invoke-Command -SSHConnection @{ HostName = $HostName } -ScriptBlock { id }\n",
     SSH_ANOTHER_CALL.replace("2 times", "3 times")),
    # A splat passes a parameter with no dash: each of these passed before.
    ("    $Code = 0\n", "    $Code = 0\n    $P = @{ HostName = $HostName; ScriptBlock = { id } }; Invoke-Command @P\n", SSH_ANOTHER_CALL),
    ("    $Code = 0\n", "    $Code = 0\n    $P = @{}; $P['HostName'] = $HostName; Invoke-Command @P\n", SSH_ANOTHER_CALL),
    ("    $Code = 0\n", "    $Code = 0\n    $P = @{}; $P.HostName = $HostName; Invoke-Command @P\n", SSH_ANOTHER_CALL),
    ("    $Code = 0\n", "    $Code = 0\n    $Other = new-pssession -HostName $HostName -Options $Ssh\n",
     "containers/invoke-atomic/run.ps1: opens 2 sessions where one, passing -Options $Ssh, is allowed"),
    ("ForwardX11 = 'no'; ", "ForwardX11 = 'no'; ProxyCommand = 'x'; ",
     "containers/invoke-atomic/run.ps1: its SSH session sets ProxyCommand = 'x', which is not one of SSH_TRUST_OPTIONS"),
]


@pytest.mark.parametrize("old, new, error", SSH_ENTRY_EDITS)
def test_ssh_options_count_only_as_items_of_the_one_block_the_one_session_takes(tools, old, new, error):
    entry = tools.root / "containers/invoke-atomic" / "run.ps1"
    text = entry.read_text(encoding="utf-8")
    assert text.count(old) == 1, old
    entry.write_text(text.replace(old, new, 1), encoding="utf-8")
    gitrepo.stage(tools.root, "containers/invoke-atomic")
    assert error in _errors(tools, "check_tool_trust")


def test_the_signed_host_key_counts_only_as_the_value_of_host_public(tools):
    prof = tools.root / "profiles" / "emulate" / "invoke-atomic.run.yaml"
    kept = prof.read_text(encoding="utf-8")
    moved = kept.replace('-HostPublic, "{emulate.ssh_host}", -Technique, "{atomic.technique}"',
                         '-HostPublic, "{atomic.technique}", -Technique, "{emulate.ssh_host}"', 1)
    assert moved != kept
    prof.write_text(moved, encoding="utf-8")
    gitrepo.stage(tools.root, "profiles")
    errors = _errors(tools, "check_tool_trust")
    assert any("as -HostPublic in every argument template" in e for e in errors), errors


# --- A trust folder's one checked fetch -------------------------------
# jwt_tool builds on eleven ADD lines that supply holds to its tool.lock. The trust check now takes an ADD
# in a trust folder only as supply's own checked fetch, read by supply's own reader: of CHECKED_ADD's form, fetching what
# the folder's lock pins, writing outside /opt/knight under no bundle or group order name, before the bundle's copy line,
# in a folder whose RUN lines fetch nothing and that takes no parser directive. Every other ADD keeps the plain
# refusal. Failed before the change: each of jwt_tool's eleven ADD lines was refused.
UNPINNED = "https://files.pythonhosted.org/packages/00/00/extra-1.0.tar.gz"


def _jwt_dockerfile(tools, edit):
    """jwt_tool's Dockerfile in the copy with `edit` applied to its list of lines, written and staged: the new lines."""
    path = tools.root / "containers/jwt_tool" / "Dockerfile"
    lines = edit(path.read_text(encoding="utf-8").splitlines())
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    gitrepo.stage(tools.root, "containers/jwt_tool/Dockerfile")
    return lines


def _before_bundle(line):
    """An edit that puts `line` just before the bundle's copy line."""
    return lambda lines: [*lines[:lines.index(TOOL_BUNDLE_COPY)], line, *lines[lines.index(TOOL_BUNDLE_COPY):]]


def _first_add_to(dest):
    """An edit that sends the first ADD line's file to `dest` instead, so the lock still sees each artifact once."""
    def edit(lines):
        n = next(i for i, line in enumerate(lines) if line.startswith("ADD "))
        return [*lines[:n], lines[n].rsplit(" ", 1)[0] + f" {dest}", *lines[n + 1:]]
    return edit


def _first_add_after_bundle(lines):
    n = next(i for i, line in enumerate(lines) if line.startswith("ADD "))
    rest = [*lines[:n], *lines[n + 1:]]
    at = rest.index(TOOL_BUNDLE_COPY) + 1
    return [*rest[:at], lines[n], *rest[at:]]


TOOL_BUNDLE_COPY = "COPY cacert.pem /opt/knight/cacert.pem"


def test_jwt_tools_eleven_checked_add_lines_pass_the_trust_check(tools):
    lines = (tools.root / "containers/jwt_tool" / "Dockerfile").read_text(encoding="utf-8").splitlines()
    adds = [line for line in lines if line.startswith("ADD ")]
    assert len(adds) == 11 and all(tools.mod.supply.CHECKED_ADD.fullmatch(line) for line in adds), adds
    assert tools.mod.TOOL_BUNDLE_COPY == TOOL_BUNDLE_COPY
    assert _errors(tools, "check_tool_trust") == []


@pytest.mark.parametrize("edit, said, at_line", [
    # (1) Not of supply's checked form: no SHA-256 for the build to check the bytes against.
    (_before_bundle(f"ADD {UNPINNED} /tmp/wheels/extra-1.0.tar.gz"), "ADD can fetch a file or unpack an archive", True),
    # (1) Of the form, but no artifact of the folder's lock pins the address and hash: supply's own words.
    (_before_bundle(f"ADD --checksum=sha256:{'0' * 64} {UNPINNED} /tmp/wheels/extra-1.0.tar.gz"),
     f"ADD fetches {UNPINNED} with a SHA-256 no artifact of containers/jwt_tool/tool.lock pins", False),
    # (2) Into /opt/knight, by name and by a folder destination whose file takes the address's last part.
    (_first_add_to("/opt/knight/jwt_tool.tar.gz"), "ADD writes /opt/knight/jwt_tool.tar.gz, under /opt/knight", True),
    # Two leading slashes name the same place to Docker, and posixpath.normpath keeps them.
    (_first_add_to("//opt/knight/jwt_tool.tar.gz"), "ADD writes /opt/knight/jwt_tool.tar.gz, under /opt/knight", True),
    (_first_add_to("//opt/knight/"), "ADD writes /opt/knight/3bc7407cf2222d6a821dcc19c776e5a1b1cb9a9b.tar.gz, under /opt/knight", True),
    (_first_add_to("/opt/knight/"), "ADD writes /opt/knight/3bc7407cf2222d6a821dcc19c776e5a1b1cb9a9b.tar.gz, under /opt/knight", True),
    # (2) Named as the bundle or the group order, outside /opt/knight too.
    (_first_add_to("/tmp/src/cacert.pem"), "ADD writes /tmp/src/cacert.pem, a file named as the bundle or the group order", True),
    (_first_add_to("/tmp/openssl.cnf"), "ADD writes /tmp/openssl.cnf, a file named as the bundle or the group order", True),
    # (3) After the bundle's copy line.
    (_first_add_after_bundle, "ADD comes after the bundle's copy line", True),
    # (4) A RUN line that fetches, and a parser directive, take the carve out away from every ADD of the folder.
    (_before_bundle("RUN --network=none curl -o /tmp/x.tgz http://192.0.2.1/x.tgz"), "RUN fetches during the build", False),
    (lambda lines: ["# syntax=docker/dockerfile:1", *lines], "containers/jwt_tool/Dockerfile:1: a parser directive", False),
])
def test_a_trust_folder_add_outside_its_one_checked_fetch_is_refused(tools, edit, said, at_line):
    lines = _jwt_dockerfile(tools, edit)
    errors = _errors(tools, "check_tool_trust")
    assert any(said in e for e in errors), errors
    if at_line:
        # The refusal names the line of the ADD it judges.
        n = next(i for i, line in enumerate(lines, start=1) if line.startswith("ADD ") and any(
            e.startswith(f"containers/jwt_tool/Dockerfile:{i}: ") and said in e for e in errors))
        assert lines[n - 1].startswith("ADD "), n
    else:
        # A fault of the folder refuses each of its ADD lines in the plain refusal's words.
        refused = [e for e in errors if "ADD can fetch a file or unpack an archive" in e]
        assert len(refused) == sum(line.startswith("ADD ") for line in lines), errors


def test_an_add_of_the_checked_form_in_another_trust_folder_keeps_ruling_955s_refusal(tools):
    # garak's lock is pypi_hash, not the kind whose build fetches by checked ADD lines, so a checked line is refused
    # there as every ADD was before.
    line = f"ADD --checksum=sha256:{'0' * 64} {UNPINNED} /tmp/extra-1.0.tar.gz"
    n = _append(tools, "containers/garak/Dockerfile", line)
    assert '"kind":"pypi_hash"' in (tools.root / "containers/garak" / "tool.lock").read_text(encoding="utf-8")
    errors = _errors(tools, "check_tool_trust")
    assert f"containers/garak/Dockerfile:{n}: ADD can fetch a file or unpack an archive into the image; a tool folder copies each file by name with COPY" in errors, errors
