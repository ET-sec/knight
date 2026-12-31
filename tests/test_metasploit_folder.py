"""The Metasploit image folder, check only, driven through msfrpcd.

The image is Metasploit's own Docker Hub image pinned by its digest, with Knight's in-image driver (driver.rb), its
build-time self-test (selftest.rb) and the module allowlist copied in. The driver reads one JSON request, starts
msfrpcd on loopback inside the call's own container, sends exactly one module.check and prints one line. Every remote
procedure call (RPC) goes through one function whose method must be on a closed, frozen list, so module.execute cannot
be sent. These tests hold the folder's text, since no test here runs Ruby or a
container; the self-test, run by the Docker build with no network, sends the refused requests for real (selftest.rb).

The folder takes no tool.lock in this half: supply.lock_problems refuses a lock whose tool has no build folder in
catalog/tools.yaml, and the catalog's wrapper line comes with the half that holds the catalog's lock. The lock entry
that half commits is built below, and supply.pin_problems holds the folder to it now.
"""
from __future__ import annotations

import re
import shutil
from pathlib import Path

import pytest
import yaml

from knight import supply

REPO = Path(__file__).resolve().parents[1]
FOLDER = REPO / "containers/metasploit"
DIGEST = "sha256:bec4e92cb203ae8a99883b424aaa063cd566b25a791be8bbe53facdc91995bda"
IMAGE = f"metasploitframework/metasploit-framework:6.5.14@{DIGEST}"
# The entry the catalog half commits as containers/metasploit/tool.lock: the image, pinned by digest, signed by nothing Knight
# checks (registry_digest), published 2026-12-03.
ENTRY = {"format": supply.LOCK_FORMAT, "tool": "metasploit", "version": "6.5.14", "tier": "repo",
         "artifacts": [{"name": "image", "ref": IMAGE}], "signer": {"identity": "", "kind": "registry_digest"},
         "signature": "", "released": "2026-12-03", "folder": "metasploit"}
METHODS = ["auth.login", "module.check", "module.results", "module.ack", "auth.logout"]
MODULE = "exploit/multi/http/apache_couchdb_erlang_rce"
# The closed set of module families: a fixed list holding the one family in use.
FAMILIES = ["default_credential"]


def text(name: str, folder: Path = FOLDER) -> str:
    return (folder / name).read_text(encoding="utf-8")


def lines(folder: Path = FOLDER) -> list[str]:
    """The Dockerfile's instructions, comments dropped and continuations joined."""
    joined = re.sub(r"\\\n", " ", text("Dockerfile", folder))
    return [" ".join(line.split()) for line in joined.splitlines() if line.strip() and not line.lstrip().startswith("#")]


def row() -> supply.TrustRow:
    [found] = [r for r in supply.trust_rows(REPO) if r.tool == "metasploit"]
    return found


def copy(tmp_path: Path) -> Path:
    shutil.copytree(FOLDER, tmp_path / "metasploit")
    return tmp_path / "metasploit"


def rewrite(folder: Path, old: str, new: str) -> None:
    body = text("Dockerfile", folder)
    assert body.count(old) == 1, old
    (folder / "Dockerfile").write_text(body.replace(old, new), encoding="utf-8")


def ruby_function(source: str, name: str) -> list[str]:
    """The body lines of `def self.<name>` in driver.rb, up to its `end` at the same indent."""
    found = re.search(rf"(?m)^(?P<indent> *)def self\.{name}\b.*$", source)
    assert found is not None, name
    rest = source[found.end():].splitlines()[1:]
    close = found["indent"] + "end"
    return rest[:rest.index(close)]


# --- the base and the build -------------------------------------------------------------------------------------------

def test_the_base_is_metasploits_image_by_its_exact_digest_and_nothing_else_is_fetched():
    instructions = lines()
    assert [line for line in instructions if line.upper().startswith("FROM ")] == [f"FROM {IMAGE}"]
    assert not [line for line in instructions if line.upper().startswith("ADD ")]
    for line in instructions:
        if line.upper().startswith("RUN "):
            assert not re.search(r"://|(?<![\w.-])(?:curl|wget|apt-get|apk|gem|bundle|git|pip3?)(?![\w.-])", line), line
            assert "<<" not in line, line


def test_every_run_step_has_no_network_and_checks_the_architecture():
    runs = [line for line in lines() if line.upper().startswith("RUN ")]
    assert len(runs) == 2
    assert all(line.startswith("RUN --network=none ") for line in runs)
    # Docker Hub publishes the image for linux/amd64 alone: a build elsewhere stops at the first step with one line.
    assert "test \\\"$(uname -m)\\\" = x86_64 || { echo 'metasploit builds for linux/amd64 only' >&2; exit 1; }" in runs[0]


def test_ruby_and_nmap_lose_their_file_capabilities_so_the_driver_runs_with_every_capability_dropped():
    # The base gives ruby and nmap cap_net_raw and cap_net_bind_service as file capabilities; a container Knight runs
    # drops every capability, and the kernel refuses to exec a file whose capabilities it cannot grant.
    [first] = [line for line in lines() if line.startswith("RUN --network=none ")][:1]
    assert "/usr/sbin/setcap -r \\\"$(command -v ruby)\\\"" in first
    assert "/usr/sbin/setcap -r \\\"$(command -v nmap)\\\"" in first


def test_no_port_is_exposed_and_the_image_runs_unprivileged_with_the_driver_as_its_entry_point():
    instructions = lines()
    assert not [line for line in instructions if line.upper().startswith("EXPOSE")]
    users = [line for line in instructions if line.upper().startswith("USER ")]
    assert users == ["USER 65534:65534"]
    assert instructions[-1] == 'ENTRYPOINT ["/usr/local/bin/ruby", "/opt/knight/driver.rb"]'
    assert "COPY --chmod=0444 driver.rb selftest.rb allowlist.yaml upstream.sha256 /opt/knight/" in instructions


def test_the_self_test_runs_as_nobody_offline_before_the_entry_point():
    instructions = lines()
    selftest = 'RUN --network=none ["/usr/local/bin/ruby", "/opt/knight/selftest.rb"]'
    assert instructions.count(selftest) == 1
    at = instructions.index(selftest)
    assert instructions.index("USER 65534:65534") < at < len(instructions) - 1
    assert instructions.index("COPY --chmod=0444 driver.rb selftest.rb allowlist.yaml upstream.sha256 /opt/knight/") < at


def test_the_folder_holds_its_six_files_and_no_key_or_lock():
    assert sorted(p.name for p in FOLDER.iterdir()) == ["Dockerfile", "README.md", "allowlist.yaml", "driver.rb",
                                                         "selftest.rb", "upstream.sha256"]
    for path in FOLDER.iterdir():
        assert "PRIVATE KEY" not in path.read_text(encoding="utf-8"), path.name


# --- the driver: one send function on a closed list -------------------------------------------------------------------

def test_the_driver_method_list_is_exactly_the_closed_list_and_frozen():
    driver = text("driver.rb")
    [found] = re.findall(r"(?m)^  METHODS = %w\[([^\]]*)\]\.freeze$", driver)
    assert found.split() == METHODS
    assert "module.execute" not in driver
    assert "frozen_string_literal: true" in driver.splitlines()[0]


def test_the_one_send_function_checks_the_method_before_anything_touches_a_socket():
    driver = text("driver.rb")
    body = ruby_function(driver, "rpc")
    statements = [line.strip() for line in body if line.strip() and not line.strip().startswith("#")]
    assert statements[0] == ("raise Refused, \"RPC method #{method.inspect} is not on the driver's closed list\" "
                             "unless METHODS.include?(method)")
    assert statements[1] == "raise Refused, 'one module.check per container' if method == 'module.check' && session.checks.positive?"
    # The one place a connection is made, after both guards, with no proxy taken from the environment.
    network = [i for i, line in enumerate(statements) if re.search(r"Net::HTTP|Socket|TCP", line)]
    assert network and min(network) > 1
    assert "http = Net::HTTP.new(LOOPBACK, session.port, nil)" in statements
    # The only other socket is port_refuses?'s connect to the RPC port before msfrpcd starts, which sends nothing.
    probe = ruby_function(driver, "port_refuses?")
    assert not [line for line in probe if re.search(r"\b(?:write|put|puts|send|print|syswrite)\b|<<", line)], probe
    outside = driver.replace("\n".join(body), "").replace("\n".join(probe), "")
    assert not re.search(r"Net::HTTP|TCPSocket|Socket\.|Socket\b|UDPSocket|open-uri|URI\.open", outside)
    # Every send names its method as a literal on the list, through rpc alone.
    sends = re.findall(r"\brpc\(session, '([^']+)'", driver)
    assert sorted(set(sends)) == sorted(METHODS)
    assert driver.count("module.check'") >= 1 and sends.count("module.check") == 1


def test_msfrpcd_listens_on_loopback_alone_with_credentials_kept_off_its_command_line():
    driver = text("driver.rb")
    [argv] = re.findall(r"(?m)^  MSFRPCD_ARGV = \[(.*)\]\.freeze$", driver)
    words = [w.strip().strip("'\"") for w in argv.split(",")]
    assert words == ["/usr/local/bin/ruby", "#{APP_HOME}/msfrpcd", "-a", "LOOPBACK", "-p", "RPC_PORT.to_s", "-S",
                     "-f", "-n", "-u", "RPC_PATH"]
    assert "  LOOPBACK = '127.0.0.1'" in driver.splitlines()
    # 0.0.0.0 appears only as the start of a refused target block, never as an address msfrpcd binds.
    assert re.findall(r"0\.0\.0\.0\S*", driver) == ["0.0.0.0/8"]
    assert "-P" not in words and "-U" not in words
    spawn = "\n".join(ruby_function(driver, "spawn_msfrpcd"))
    assert "'MSF_RPC_USER' => user, 'MSF_RPC_PASS' => password" in spawn
    assert "unsetenv_others: true" in spawn
    assert "out: File::NULL" in spawn and "err: File::NULL" in spawn and "in: File::NULL" in spawn


def test_the_driver_never_prints_the_password_or_the_token():
    driver = text("driver.rb")
    speaks = re.compile(r"\b(?:puts|print|warn|p|pp|write|syswrite|printf)\b|\$std(?:out|err)|STD(?:OUT|ERR)|inspect|raise")
    for line in driver.splitlines():
        if speaks.search(line):
            assert not re.search(r"password|\btoken\b|session\.token|reply\['token'\]", line), line
    # Its one output line carries the check code and the module reference alone.
    assert "JSON.generate({ 'code' => code, 'module' => ref })" in driver
    assert driver.count("$stdout.") == 1
    # A failure names its exception class, never its message, which could carry text the driver did not write.
    assert 'warn("knight-metasploit: failed: #{e.class}")' in driver


def test_the_request_is_held_to_a_closed_key_set_and_shapes_before_anything_starts():
    driver = text("driver.rb")
    [keys] = re.findall(r"(?m)^  REQUEST_KEYS = %w\[([^\]]*)\]\.freeze$", driver)
    assert keys.split() == ["module", "rhosts", "rport", "dist_port"]
    main = "\n".join(ruby_function(driver, "main"))
    assert "call = request(read_request, listed)" in main
    assert main.index("request(") < main.index("source_held?(") < main.index("check(")


# The request is read with a total deadline, so a caller that never closes stdin cannot hold the
# container.
def test_the_request_is_read_with_a_total_deadline():
    driver = text("driver.rb")
    assert "$stdin.read" not in driver
    reader = "\n".join(ruby_function(driver, "read_request"))
    assert "read_nonblock(" in reader and "exception: false" in reader
    assert ".wait_readable(" in reader and "deadline - monotonic" in reader
    assert "raise Refused, 'the request did not arrive in time'" in reader
    assert re.search(r"(?m)^  STDIN_WAIT = \d+$", driver)
    selftest = text("selftest.rb")
    assert "check('a request that never ends is refused at its deadline')" in selftest


# The host is never an address that reaches this container, a link-local service or a group.
def test_special_addresses_are_refused_as_the_host():
    driver = text("driver.rb")
    [nets] = re.findall(r"(?m)^  REFUSED_NETS = %w\[([^\]]*)\]\.map", driver)
    assert nets.split() == ["0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32"]
    request = "\n".join(ruby_function(driver, "request"))
    assert "raise Refused, 'rhosts is a special address' if special_address?(data['rhosts'])" in request
    selftest = text("selftest.rb")
    for address in ("0.0.0.0", "127.0.0.1", "169.254.169.254", "224.0.0.1", "224.255.255.255", "255.255.255.255"):
        assert f"'{address}'" in selftest, address


# The credentials go only to the msfrpcd the driver started.
def test_the_rpc_port_must_refuse_before_msfrpcd_starts_and_be_held_by_it_before_the_login():
    driver = text("driver.rb")
    check = "\n".join(ruby_function(driver, "check"))
    refused = "raise Failed, 'the RPC port on 127.0.0.1 answered before msfrpcd started' unless port_refuses?(RPC_PORT)"
    assert refused in check
    assert check.index(refused) < check.index("spawn_msfrpcd(") < check.index("await_listener(") < check.index("login(")
    owned = "\n".join(ruby_function(driver, "listener_owned?"))
    assert "/proc/net/tcp" in driver and "/proc/#{pid}/fd" in owned
    # A listener counts only bound to 127.0.0.1 alone.
    assert "  LOOPBACK_HEX = '0100007F'" in driver.splitlines()
    assert "rows.any? { |local, _| local != format('%s:%04X', LOOPBACK_HEX, port) }" in owned
    awaited = "\n".join(ruby_function(driver, "await_listener"))
    assert "raise Failed, 'a process other than msfrpcd holds the RPC port'" in awaited
    selftest = text("selftest.rb")
    for name in ("the RPC port refuses before msfrpcd starts", "a port with a listener does not refuse",
                 "a listener this process holds is owned by it", "a listener is not owned by another process",
                 "a listener bound to every address is not owned, even by this process"):
        assert f"check('{name}')" in selftest, name


# The self-test drives KnightDriver.check and main end to end against a fake msfrpcd in-process,
# with msfrpcd's start and stop stubbed. Each assertion named here is a check of its own, so deleting one fails here.
def test_the_self_test_drives_the_whole_call_path_against_a_fake_msfrpcd():
    selftest = text("selftest.rb")
    # Only msfrpcd's start is stubbed: the driver's own stop ends the fake, so the stop is held too.
    assert re.findall(r"def KnightDriver\.(\w+)", selftest) == ["spawn_msfrpcd"]
    assert "fork do" in selftest
    assert "KnightDriver.check(call)" in selftest
    assert "KnightDriver.main" in selftest
    for name in ("the call sends auth.login, module.check, module.results until done, module.ack and auth.logout",
                 "module.check carries exactly RHOSTS and RPORT with the typed values",
                 "the call returns the check code and stops the msfrpcd it started",
                 "main prints the verdict line alone and exits 0"):
        assert f"check('{name}')" in selftest, name
    expected = "%w[auth.login module.check module.results module.results module.ack auth.logout]"
    assert expected in selftest
    assert "{ 'RHOSTS' => '192.0.2.10', 'RPORT' => 4369 }" in selftest
    assert "#<struct Msf::Exploit::CheckCode code=\"vulnerable\"" in selftest


# The second source is the upstream tag, compared file by file with the image's copies.
UPSTREAM = {
    "modules/exploits/multi/http/apache_couchdb_erlang_rce.rb":
        "5cc187043cffddae85e6d5b7af03da30f8403889c408ae20256d2a5763b72472",
    "lib/msf/core/rpc/v10/rpc_module.rb": "193133adf664ea3e420ca62d043e7268cb047be7a6e817ee8db6417de8b18165",
    "lib/msf/core/rpc/v10/service.rb": "8666a0af542d7198e1cd421b74266ee58dba5e50acef9444cf7ffc8f9b84d92b",
    # The two files on the credential and bind path, pinned at the tag too.
    "msfrpcd": "53f32b78e573768ca1b671efc668028b3585f49241bee2704e22391fda0e9bca",
    "plugins/msgrpc.rb": "14efffeca592916fd6df0eeddfef72be0a8efab1681ecf17cba4ff824bf1f7c4",
}


def test_the_folder_pins_the_upstream_tags_hashes_and_the_build_holds_the_image_to_them():
    assert text("upstream.sha256") == "".join(f"{digest}  {path}\n" for path, digest in UPSTREAM.items())
    [module] = yaml.safe_load(text("allowlist.yaml"))["modules"]
    assert module["source_sha256"] == UPSTREAM["modules/exploits/multi/http/apache_couchdb_erlang_rce.rb"]
    driver = text("driver.rb")
    assert "  UPSTREAM_SUMS = '/opt/knight/upstream.sha256'" in driver.splitlines()
    selftest = text("selftest.rb")
    assert "check(\"the image's #{path} is the file at the upstream tag\")" in selftest
    assert "check('the allowlisted module is pinned at the upstream tag')" in selftest
    assert "check('the upstream pins name the module, the two RPC files, msfrpcd and the msgrpc plugin')" in selftest
    second = " ".join(row().second_source)
    assert "upstream.sha256" in second and "release tag 6.5.14" in second
    readme = " ".join(text("README.md").split())
    assert "The hashes come from the tag, never from the new image." in readme


# --- the self-test sends what the driver must refuse -------------------------------------------------------------------

def test_the_self_test_sends_module_execute_and_an_unlisted_method_and_holds_both_refused_before_a_connection():
    selftest = text("selftest.rb")
    assert "require_relative 'driver'" in selftest
    assert re.search(r"refused_before_connecting\(\s*'module\.execute'", selftest)
    assert re.search(r"refused_before_connecting\(\s*'console\.write'", selftest)
    # The refusal is held against a live loopback listener that saw no connection, and a listed method reaches it.
    assert "accept_nonblock(exception: false) == :wait_readable" in selftest
    assert "KnightDriver.rpc(session, 'auth.login'" in selftest
    assert 'puts "knight-selftest: ok, #{@count} checks"' in selftest
    assert "warn \"knight-selftest: failed: #{name}\"" in selftest and "exit 1" in selftest


# --- the allowlist -----------------------------------------------------------------------------------------------------

def test_the_allowlist_holds_one_module_check_only_in_the_closed_family_set():
    body = text("allowlist.yaml")
    first = [line for line in body.splitlines() if line.strip() and not line.startswith("#")][0]
    assert first == "format: knight-metasploit-allowlist/1"
    header = " ".join(line.lstrip("# ") for line in body.splitlines() if line.startswith("#"))
    assert "A module whose check changes the target does not enter, whatever its family." in header
    data = yaml.safe_load(body)
    assert list(data) == ["format", "families", "modules"]
    assert data["families"] == FAMILIES
    [module] = data["modules"]
    assert list(module) == ["ref", "mode", "family", "source_sha256", "ports", "reviewer"]
    assert (module["ref"], module["mode"], module["family"]) == (MODULE, "check", "default_credential")
    assert module["source_sha256"] == "5cc187043cffddae85e6d5b7af03da30f8403889c408ae20256d2a5763b72472"
    assert list(module["ports"]) == ["rport", "dist_port"]
    assert "monster" in module["reviewer"] and "sends no command" in module["reviewer"]
    # The line says what the check really sends, and what bounds it.
    reviewer = " ".join(module["reviewer"].split())
    assert "retry_until_truthy resends the name message with a doubling backoff for up to 60 s" in reviewer
    assert "connects to every port the port mapper names" in reviewer
    assert "the later network pin admits only RPORT and the typed distribution port (plan-r3, L1)" in reviewer
    assert "one name message and one challenge reply" not in reviewer
    driver = text("driver.rb")
    assert re.findall(r"(?m)^  FAMILIES = %w\[([^\]]*)\]\.freeze$", driver) == [" ".join(FAMILIES)]


def test_the_four_family_lists_are_equal():
    # The allowlist's, the driver's, the harness's and the catalog's, so none of them grows alone.
    from knight import emulate_screen, profile

    catalog = yaml.safe_load((REPO / "catalog" / "tools.yaml").read_text(encoding="utf-8"))["catalog"]["tools"]["metasploit"]["module_families"]
    allowed = yaml.safe_load(text("allowlist.yaml"))["families"]
    [driver] = re.findall(r"(?m)^  FAMILIES = %w\[([^\]]*)\]\.freeze$", text("driver.rb"))
    assert catalog == {"check": FAMILIES} and allowed == FAMILIES and driver.split() == FAMILIES and sorted(emulate_screen.MODULE_FAMILIES) == sorted(FAMILIES)
    # One list: the harness and the repo checker, whose Python has PyYAML alone, take it from the one module that needs no more.
    assert profile.emulate_screen.MODULE_FAMILIES is emulate_screen.MODULE_FAMILIES


# --- the supply chain ---------------------------------------------------------------------------------------------------

def test_the_trust_row_is_registry_digest_with_a_second_source_and_a_cooldown():
    found = row()
    assert (found.kind, found.identity, found.key_file, found.file_sha256) == ("registry_digest", "", "", "")
    assert found.hosts == ("registry-1.docker.io",)
    assert found.second_source and found.cooldown_days == 7
    assert "metasploit" not in supply.NO_IDENTITY_EXEMPT


def test_the_folder_pins_clean_against_the_lock_its_catalog_half_commits():
    assert supply.parse_lock(supply.canonical_lock_bytes(ENTRY), "containers/metasploit/tool.lock") == ENTRY
    assert supply.pin_problems(FOLDER, ENTRY, row()) == []


def test_a_base_not_pinned_by_digest_is_refused(tmp_path):
    folder = copy(tmp_path)
    rewrite(folder, f"FROM {IMAGE}", "FROM metasploitframework/metasploit-framework:6.5.14")
    assert supply.pin_problems(folder, ENTRY, row()) != []


@pytest.mark.parametrize("run", ['RUN --network=none ["wget", "-q", "https://example.com/x"]',
                                 "RUN --network=none gem install msfrpc-client --source https://rubygems.org"])
def test_a_run_that_fetches_is_refused(tmp_path, run):
    folder = copy(tmp_path)
    rewrite(folder, "USER 65534:65534", f"{run}\nUSER 65534:65534")
    assert supply.pin_problems(folder, ENTRY, row()) != []


def test_the_folder_is_on_dependabots_docker_list():
    body = (REPO / ".github" / "dependabot.yml").read_text(encoding="utf-8")
    assert "      - /containers/mcpfuzz\n      - /containers/metasploit\n      - /containers/naabu\n" in body


def test_the_readme_counts_the_files_the_upstream_sums_hold():
    # Two sentences said three files where upstream.sha256 holds five.
    count = {3: "three", 4: "four", 5: "five", 6: "six"}[len(text("upstream.sha256").splitlines())]
    readme = text("README.md")
    assert f"the {count} files against their hashes at the upstream tag" in readme
    assert f"Fetch the {count} files in `upstream.sha256`" in readme
    assert count == "three" or "three files" not in readme
