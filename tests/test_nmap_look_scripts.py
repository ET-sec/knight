"""nmap's scripts that only look: which ones a call may run, what each run is told, and the marks that hold them."""

import re
from pathlib import Path

import fakebackend
import pytest
import sealed
import yaml

from knight import coverage, estimate, profile, run
from test_nmap_scripts import document, script
from test_run import SCAN, home, verified  # noqa: F401  (home and verified are fixtures)


ROOT = Path(__file__).resolve().parents[1]
CATALOG = yaml.safe_load((ROOT / "catalog" / "tools.yaml").read_text(encoding="utf-8"))["catalog"]["tools"]
SLOTS = {"resolved_ip": "192.0.2.10", "limits.requests_per_second_per_target": "50", "nmap.script_args": "x=y"}
# The scripts Knight read and leaves off, with why. A look script nmap ships is on, or here.
LEFT_OFF = {
    "dicom-cfind-ls": "lists patients by name",
    "dns-client-subnet-scan": "asks the container's own resolver when no server is named",
    "http-fetch": "its result is files in a container that is thrown away",
    "http-vhosts": "asks the address for sites the signed scope does not name",
    "iec61850-mms": "not in the image, and its library is broken in 7.993",
    "ip-geolocation-map-kml": "writes a file, and sends nothing",
    "ip-geolocation-maxmind": "needs a database file the image does not hold",
    "targets-ipv6-eui64": "makes new targets", "targets-ipv6-map4to6": "makes new targets", "targets-ipv6-wordlist": "makes new targets",
    "targets-xml": "makes new targets",
    "unittest": "tests nmap itself",
}


def prof(name):
    return profile.load("scout", "nmap-scripts", catalog_profile=name)


def named(argv):
    return argv[argv.index("--script") + 1].split(",")


def every():
    """Each set's scripts, by profile and set."""
    return {(name, mode): named(argv) for name in ("look", "fragile") for mode, argv in prof(name).data["argv_by_profile"].items()}


def test_191_scripts_look_anywhere_in_scope_and_7_only_at_staging():
    held = every()
    look = [s for (name, _), scripts in held.items() if name == "look" for s in scripts]
    fragile = [s for (name, _), scripts in held.items() if name == "fragile" for s in scripts]
    assert (len(look), len(set(look)), len(fragile), len(set(fragile))) == (191, 191, 7, 7)
    assert not set(look) & set(fragile) and not (set(look) | set(fragile)) & set(LEFT_OFF)
    assert len(look) + len(fragile) + len(LEFT_OFF) == 210
    # What a call may name one by one is what the sets hold, no more.
    assert prof("chosen").data["inputs"]["scripts"]["values"] == sorted(look) and prof("chosen").data["inputs"]["scripts"]["max_items"] == 191


def test_no_script_is_named_by_a_category_a_folder_or_a_pattern():
    # nmap reads "default", "vuln and safe", "http-*", a leading "+" and a path in --script too, and each would run more.
    for scripts in every().values():
        assert all(re.fullmatch(r"[a-z0-9]+([.-][a-z0-9]+)*", s) for s in scripts)
        assert not set(scripts) & {"all", "default", "safe", "vuln", "version", "discovery", "auth", "intrusive", "brute", "dos", "exploit", "external",
                                   "fuzzer", "malware", "broadcast"}


def test_a_call_runs_the_scripts_it_names_and_no_other():
    argv = prof("chosen").argv({"mode": "chosen", "scripts": ["http-robots.txt", "http-title"], "ports": [8080, 80]}, SLOTS)
    assert named(argv) == ["http-robots.txt", "http-title"] and argv[argv.index("-p") + 1] == "80,8080"
    for bad in ([], ["http-put"], ["http-title", "http-title"], ["all"], "http-title", ["http-vhosts"], ["+http-title"]):
        with pytest.raises(profile.ProfileError):
            prof("chosen").argv({"mode": "chosen", "scripts": bad, "ports": [80]}, SLOTS)
    for name in ("look", "chosen", "fragile"):
        with pytest.raises(profile.ProfileError):  # no port, and an argument of the call's own
            prof(name).argv({}, SLOTS)
        with pytest.raises(profile.ProfileError, match="unknown input"):
            prof(name).argv({"ports": [80], "script_args": "newtargets"}, SLOTS)


@pytest.mark.parametrize("name", ["look", "chosen", "fragile"])
def test_the_amounts_are_defaults_a_call_raises(name):
    p = prof(name)
    more = {"look": {}, "chosen": {"mode": "chosen", "scripts": ["http-title"]}, "fragile": {"script_set": "medical"}}[name]
    argv = p.argv({"ports": [80], **more}, SLOTS)
    assert argv[argv.index("--max-parallelism") + 1] == "1" and argv[argv.index("--script-timeout") + 1] == "300"
    argv = p.argv({"ports": [80], "at_once": 20, "script_seconds": 7200, **more}, SLOTS)
    assert argv[argv.index("--max-parallelism") + 1] == "20" and argv[argv.index("--script-timeout") + 1] == "7200"
    assert p.time_limit({"ports": [80], **more}, 50) == p.timeout_seconds == 3600
    assert p.time_limit({"ports": [80], "minutes": 600, **more}, 50) == 36000


def test_a_time_input_that_is_no_whole_number_of_minutes_is_refused():
    data = yaml.safe_load((ROOT / "profiles" / "scout" / "nmap-scripts.look.yaml").read_text(encoding="utf-8"))
    profile.validate(data, "scout", "nmap-scripts")
    for bad in ("nowhere", "script_set", 5, None):
        with pytest.raises(profile.ProfileError, match="time_input"):
            profile.validate({**data, "time_input": bad}, "scout", "nmap-scripts")
    # The profile's own time limit is what a call that names no minutes gets, so the two agree.
    with pytest.raises(profile.ProfileError, match="time_input"):
        profile.validate({**data, "timeout_seconds": 3601}, "scout", "nmap-scripts")


def test_every_tool_that_runs_the_nmap_program_is_held_to_nmaps_own_flag_rules():
    # The rules go by the tool's name, so a second name for the same program slipped past all three: the profiles would
    # not load, and a table with -oX alone would have let one write a file.
    files = [yaml.safe_load(p.read_text(encoding="utf-8")) for p in sorted((ROOT / "profiles").rglob("*.yaml"))]
    names = {d["tool"] for d in files if d.get("binary") == "/usr/bin/nmap"}
    assert names == {"nmap", "nmap-scripts"} == set(profile.HELD_FLAGS) == set(profile.LETTER_FLAGS) == set(profile.ONE_DASH_LONG_FLAGS) - {"naabu"}


@pytest.mark.parametrize("words", [["-oX", "/tmp/x"], ["-oX/tmp/x"], ["-oN", "-"], ["-sVC"], ["-sC"], ["-sTI"], ["-A"], ["-iL", "/x"], ["--script-args-file", "/x"],
                                   ["--datadir", "/x"], ["--proxies", "x"], ["-b", "x"]], ids="_".join)
def test_a_script_profile_that_writes_a_file_or_runs_more_is_refused(words):
    for name in ("look", "chosen", "fragile", "guest"):
        data = yaml.safe_load((ROOT / "profiles" / "scout" / f"nmap-scripts.{name}.yaml").read_text(encoding="utf-8"))
        profile.validate(data, "scout", "nmap-scripts")
        mode = next(iter(data["argv_by_profile"]))
        data["argv_by_profile"][mode] = [*data["argv_by_profile"][mode], *words]
        with pytest.raises(profile.ProfileError):
            profile.validate(data, "scout", "nmap-scripts")


# --- what the scripts are told --------------------------------------------------------------------------------------


def told(target, rate=50, **values):
    return run.script_slots(prof("look"), {"pages": 20, "at_once": 1, **values}, target, rate)["nmap.script_args"]


def test_the_scripts_are_told_the_approved_name_and_who_asks():
    words = told("www.example.com", pages=500).split(",")
    assert words == ["http.host=www.example.com", "tls.servername=www.example.com", "dns-zone-transfer.domain=www.example.com",
                     "dns-nsec-enum.domains=www.example.com", "dns-nsec3-enum.domains=www.example.com", "httpspider.maxpagecount=500",
                     "smb2-vuln-uptime.skip-os=true", "http.useragent=knight-nmap-scripts", "smbnoguest=true"]


@pytest.mark.parametrize("address", ["192.0.2.10", "2001:db8::10"])
def test_a_target_named_by_address_gives_no_site_name(address):
    assert told(address) == "httpspider.maxpagecount=20,smb2-vuln-uptime.skip-os=true,http.useragent=knight-nmap-scripts,smbnoguest=true"


@pytest.mark.parametrize("target", ["a,newtargets", "a b", "a={x}", 'a"b', "a\nb", "", "a'b", "-a", "a..b", None, 7])
def test_a_target_that_could_end_its_argument_is_refused(target):
    # nmap splits these on a comma, and `newtargets` would let a script add hosts nobody approved.
    with pytest.raises(profile.ProfileError, match="cannot name the site to nmap's scripts"):
        told(target)


def test_no_word_the_scripts_are_told_lets_one_write_sign_in_or_add_a_target():
    words = {w.partition("=")[0] for w in told("www.example.com").split(",")}
    assert not {w for w in words if re.search(r"newtargets|user|pass|method|save|filename|out$|test-all|intensive|lookup|check-latest|nameserver", w.replace("useragent", ""))}


@pytest.mark.parametrize("target", ["www.example.com", "192.0.2.10"])
def test_the_guest_profile_alone_tries_the_windows_guest_account(target):
    # Failed before: the three ms-sql scripts, on a call that also names an open port 139 or 445, had nmap sign in as guest with an empty
    # password in the look and chosen profiles, which no signature covers.
    for name in ("look", "chosen", "fragile"):
        assert "smbnoguest=true" in run.script_slots(prof(name), {"pages": 20, "at_once": 1}, target, 50)["nmap.script_args"].split(",")
    words = run.script_slots(prof("guest"), {"at_once": 1}, target, 50)["nmap.script_args"].split(",")
    assert not [w for w in words if w.startswith(("smbnoguest", "httpspider"))] and words[-1] == "http.useragent=knight-nmap-scripts"


def test_another_exploit_profile_of_this_tool_would_not_try_the_guest_account():
    # Failed before its fix: the run loop went by the class, so an exploit profile written for something else would have signed in unsaid.
    other = profile.Profile({**prof("guest").data, "catalog_profile": "other"})
    assert "smbnoguest=true" in run.script_slots(other, {"at_once": 1}, "192.0.2.10", 50)["nmap.script_args"].split(",")


def test_the_guest_profile_runs_the_three_scripts_that_look_for_a_database_through_file_sharing_and_no_other():
    argv = prof("guest").argv({"mode": "guest", "ports": [445, 1433]}, SLOTS)
    assert named(argv) == ["ms-sql-dac", "ms-sql-info", "ms-sql-ntlm-info"] and argv[argv.index("-p") + 1] == "445,1433"
    # Each stays in the profiles that only look as well, so nothing nmap does left the tool: the try moved under a signature.
    assert set(named(argv)) <= set(prof("chosen").data["inputs"]["scripts"]["values"]) and set(named(argv)) <= set(every()[("look", "databases")])
    with pytest.raises(profile.ProfileError, match="unknown input"):
        prof("guest").argv({"mode": "guest", "ports": [445], "minutes": 5}, SLOTS)


def test_a_profile_that_asks_for_no_script_argument_gets_none():
    assert run.script_slots(profile.load("scout", "nmap"), {}, "a,b", 50) == {}


# --- the run --------------------------------------------------------------------------------------------------------


CALL = {**SCAN, "tool": "nmap-scripts", "profile": "look", "inputs": {"script_set": "web", "ports": [3000]}}


def test_a_look_call_runs_its_set_and_keeps_what_the_scripts_said(verified, home, monkeypatch):  # noqa: F811
    asked = []
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: asked.append(call) or run.gate.Decision(True, []))
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["nmap-scripts.look"] = lambda r: document(script("http-title", "OWASP Juice Shop"))
    result = run.execute(dict(CALL), verified[0], verified[2])
    assert result.status == "done", result.reasons
    assert [r["lines"] for r in sealed.body(result.record)["script_results"]] == [["OWASP Juice Shop"]]
    told_it = result.argv[result.argv.index("--script-args") + 1]
    assert told_it.startswith("http.host=juice-shop.lab.test,") and result.argv[-1] == "172.18.0.2"


@pytest.mark.parametrize("name", ["look", "chosen", "fragile"])
def test_no_call_runs_more_scripts_at_once_than_the_signed_requests_a_second(name):
    # nmap's --max-rate does not hold its scripts, so 100 of them at once would ask a host signed at 5 a second for far more.
    values = {"pages": 20, "at_once": 6}
    with pytest.raises(profile.ProfileError, match="^at_once 6 is above the 5 requests a second the signed scope allows for a target$"):
        run.script_slots(prof(name), values, "www.example.com", 5)
    assert run.script_slots(prof(name), {**values, "at_once": 5}, "www.example.com", 5)


def test_a_call_past_the_signed_rate_is_refused_before_anything_runs(verified, home, monkeypatch):  # noqa: F811
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers["nmap-scripts.look"] = lambda r: document(script("http-title", "OWASP Juice Shop"))
    slow = dict(verified[0], limits={**(verified[0].get("limits") or {}), "requests_per_second_per_target": 5})
    result = run.execute({**CALL, "inputs": {**CALL["inputs"], "at_once": 100}}, slow, verified[2])
    assert result.status == "refused" and fake.tools == []
    assert result.reasons == ["at_once 100 is above the 5 requests a second the signed scope allows for a target"]


def test_the_page_names_every_look_script_its_maker_marks_as_more_than_a_look():
    page = (ROOT / "docs" / "tools" / "scout.md").read_text(encoding="utf-8")
    marked = page.split("**Marked by their maker, and on all the same.**")[1].split("\n### ")[0]
    named = set(re.findall(r"`([a-z0-9]+(?:-[a-z0-9]+)+)`", marked))
    on = {n for one in ("look", "fragile") for argv in prof(one).data["argv_by_profile"].values() for n in argv[argv.index("--script") + 1].split(",")}
    assert len(named) == 29 and named <= on


# Read in the sources of nmap 7.993, each script and the library it calls: the look scripts that may send to a port the call does not name, and
# those that open a session with no account. Read them again when nmap moves.
OTHER_PORTS = {
    "nbstat", "smb-protocols", "smb-security-mode", "smb2-capabilities", "smb2-security-mode", "smb2-time", "smb2-vuln-uptime",
    "nfs-ls", "nfs-showmount", "nfs-statfs", "ms-sql-dac", "ms-sql-info", "ms-sql-ntlm-info", "dns-nsec3-enum", "versant-info", "p2p-conficker",
    "http-cross-domain-policy", "http-mobileversion-checker", "http-security-headers", "http-useragent-tester",
}
NO_ACCOUNT = {
    "x11-access", "ncp-serverinfo", "ncp-enum-users", "iscsi-info", "ldap-rootdse", "rpcap-info", "daap-get-library", "irc-info", "irc-botnet-channels", "nfs-ls", "nfs-statfs",
    "ms-sql-dac", "ms-sql-info", "ms-sql-ntlm-info",
}


@pytest.mark.parametrize("title, scripts", [("**Where they send.**", OTHER_PORTS), ("**With no account.**", NO_ACCOUNT)], ids=["other-ports", "no-account"])
def test_the_page_names_every_script_that_goes_to_another_port_or_opens_a_session(title, scripts):
    # Failed before: the page and the profile said that the scripts run on the ports a call names and that none signs in, and no more.
    page = (ROOT / "docs" / "tools" / "scout.md").read_text(encoding="utf-8")
    part = page.split(title, 1)[1].split("\n\n**", 1)[0]
    assert set(re.findall(r"`([a-z0-9]+(?:-[a-z0-9]+)+|nbstat)`", part)) == scripts
    assert scripts <= set(prof("chosen").data["inputs"]["scripts"]["values"])


@pytest.mark.parametrize("name", ["look", "chosen"])
def test_the_profile_and_the_safety_page_say_that_a_script_may_go_to_another_port(name):
    said = (ROOT / "profiles" / "scout" / f"nmap-scripts.{name}.yaml").read_text(encoding="utf-8")
    assert "another port of the same address" in " ".join(said.replace("\n#", " ").split())
    (row,) = [line for line in (ROOT / "docs" / "SAFETY.md").read_text(encoding="utf-8").splitlines() if line.startswith(f"| `nmap-scripts.{name}` |")]
    assert "another port of the same address" in row and "with no account" in row


def test_the_estimate_counts_a_look_calls_ports():
    p, inputs = prof("look"), {"ports": [80, 443], "minutes": 90}
    job = estimate._job({"rank": 1, "key": "k", "target": "t", "inputs": inputs}, p, p.values(inputs), 50)
    assert (job["requests"], job["requests_bound"], job["timeout_seconds"]) == (2, "at_least", 5400)


# --- the catalog ----------------------------------------------------------------------------------------------------


def test_the_catalog_calls_them_scans_and_holds_the_fragile_ones_to_staging():
    entry = CATALOG["nmap-scripts"]
    assert entry["profiles"] == {"look": "scan", "chosen": "scan", "fragile": "scan", "guest": "exploit"} and entry["profile_never_auto"] == {"guest": ["credential_use"]}
    assert entry["lanes"] == ["scout"] and entry["status"] == "current"
    assert entry["staging_only"]["profiles"] == ["fragile"] and entry["image_of"] == "nmap" and "wrapper" not in entry
    assert "profiles" not in CATALOG["nmap"], "the frozen rule sets propose nmap with no profile"


def test_scout_md_names_each_script_that_asks_about_a_known_weakness_and_the_map_counts_none():
    page = (ROOT / "docs" / "tools" / "scout.md").read_text(encoding="utf-8")
    told = page.split("**Nine ask about a known weakness.**", 1)[1].split("read what a service shows", 1)[0]
    named = set(re.findall(r"`([a-z0-9-]+)`", told))
    chosen = set(profile.load("scout", "nmap-scripts", catalog_profile="chosen").data["inputs"]["scripts"]["values"])
    assert len(named) == 9 and named <= chosen
    # No other script a call can choose says by its name that it asks about a weakness.
    assert {name for name in chosen if "vuln" in name or name in ("ssl-poodle", "ssl-dh-params")} == named
    assert not any(row[:2] == ("scout", "nmap-scripts") for row in coverage.SEEKS)
