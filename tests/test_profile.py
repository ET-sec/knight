"""Typed profile inputs: the port list and the naabu profile."""

import ast
import copy
import dataclasses
import hashlib
import json
import re
from pathlib import Path

import pytest
import yaml

from knight import approval, container, parse, parsers, profile
from knight.rules import agents

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(
    "inputs, message",
    [
        ({"port_profile": "listed"}, "ports must list at least one port for this mode"),
        ({"port_profile": "listed", "ports": []}, "ports must list at least one port for this mode"),
        ({"port_profile": "top100", "ports": [80]}, "ports is only for a mode that scans the ports it lists"),
        ({"port_profile": "listed", "ports": [80, 80]}, "must list each port once"),
        ({"port_profile": "listed", "ports": list(range(1, 1002))}, "at most 1000 of them"),
        ({"port_profile": "listed", "ports": [0]}, "list of port numbers from 1 to 65535"),
        ({"port_profile": "listed", "ports": [65536]}, "list of port numbers from 1 to 65535"),
        ({"port_profile": "listed", "ports": [True]}, "list of port numbers from 1 to 65535"),
        ({"port_profile": "listed", "ports": ["80"]}, "list of port numbers from 1 to 65535"),
        ({"port_profile": "listed", "ports": "80,443"}, "list of port numbers from 1 to 65535"),
    ],
)
def test_a_port_list_is_checked_against_its_mode(inputs, message):
    with pytest.raises(profile.ProfileError, match=message):
        profile.load("scout", "nmap").values(inputs)


def test_a_listed_scan_names_its_ports_in_one_sorted_argument():
    prof = profile.load("scout", "nmap")
    argv = prof.argv({"port_profile": "listed", "ports": [8080, 22, 3000]}, {"resolved_ip": "172.18.0.2", "limits.requests_per_second_per_target": "50"})
    assert argv[argv.index("-p") + 1] == "22,3000,8080" and argv[-1] == "172.18.0.2"
    assert prof.values({"port_profile": "top100"})["ports"] == []


def test_a_port_list_input_needs_a_cap():
    data = yaml.safe_load((ROOT / "profiles" / "scout" / "nmap.yaml").read_text())
    for cap in (None, 0, True, "10"):
        data["inputs"]["ports"] = {"type": "port_list", "default": []} | ({} if cap is None else {"max_items": cap})
        with pytest.raises(profile.ProfileError, match="needs a whole-number max_items of at least 1"):
            profile.validate(data, "scout", "nmap")


def test_the_naabu_profile_is_a_connect_scan_that_never_runs_nmap():
    prof = profile.load("scout", "naabu")
    for argv in prof.data["argv_by_profile"].values():
        assert argv[argv.index("-scan-type") + 1] == "c" and "-Pn" in argv and "-duc" in argv
    assert {"-nmap", "-nmap-cli", "-passive", "-proxy", "-up", "-o", "-cp", "-connect-payload", "-T", "-timing"} <= set(prof.data["forbidden_flags"])
    # Each mode of TCP ports says which ports refused, so a dead host is told from one with every port closed. naabu says that of no UDP port.
    assert {mode: argv.count("-port-state") for mode, argv in prof.data["argv_by_profile"].items()} == {
        "top100": 1, "top1000": 1, "all": 1, "listed": 1, "udp_common": 0, "udp_listed": 0}
    assert prof.data["parser"] == "naabu_json_v1" and prof.tool_class == "recon"


# The gate classes a nuclei call by its catalog profile and never reads the argv, so each
# nuclei profile runs its own template set alone. Failed before: profiles/infra/ held no file, and profile.py no nuclei
# rule, so detect's file, a scan class profile that runs with no approval, could have named the file-read set.
@pytest.mark.parametrize("name", ["detect", "default-logins", "file-read", "kev-verify", "services"])
def test_each_nuclei_profile_runs_its_own_template_set_alone(name):
    prof = profile.load("infra", "nuclei", catalog_profile=name)
    for argv in prof.data["argv_by_profile"].values():
        assert argv.count("--set") == 1 and argv[argv.index("--set") + 1] == name
    # Each names nuclei_jsonl_v1; the fixed flags the wrapper refuses are refused in the file too.
    assert prof.data["parser"] == "nuclei_jsonl_v1" and prof.tool_class == ("scan" if name in ("detect", "services") else "exploit")
    assert {"-dast", "-fuzz", "-code", "-headless", "-file", "-u", "-t", "-ud", "-lfa", "-iserver"} <= set(prof.data["forbidden_flags"])
    data = yaml.safe_load((ROOT / "profiles" / "infra" / f"nuclei.{name}.yaml").read_text())
    profile.validate(data, "infra", "nuclei")
    other = next(s for s in profile.NUCLEI_SETS if s != name)
    # In either template: another set, none, two, the flag spelled another way in its place, or a second flag in another
    # spelling beside it, which the wrapper's reader would refuse but a reader of the exact spelling alone would miss.
    for scheme in ("tcp",) if name == "services" else ("http", "https"):
        argv = data["argv_by_profile"][scheme]
        at = argv.index("--set")
        for bad in ([other if a == name else a for a in argv], argv[:at] + argv[at + 2:], argv + ["--set", name],
                    argv[:at] + ["-set"] + argv[at + 1:], argv[:at] + [f"--set={name}"] + argv[at + 2:],
                    argv + ["-set", other], argv + [f"--set={other}"]):
            edited = copy.deepcopy(data)
            edited["argv_by_profile"][scheme] = bad
            with pytest.raises(profile.ProfileError, match=f"names --set once, followed by its catalog profile {name}"):
                profile.validate(edited, "infra", "nuclei")
    # The arguments a family 6 call or a set input adds may not name a set either, or such a call could run another one.
    for extra in ({"family_args": {"6": ["--set", other]}}, {"argv_when_set": {"port": ["--set", other]}}):
        with pytest.raises(profile.ProfileError, match="never in family_args or argv_when_set"):
            profile.validate(dict(data, **extra), "infra", "nuclei")
    with pytest.raises(profile.ProfileError, match="is the catalog profile of one of its template sets"):
        profile.validate(dict(data, catalog_profile="dast"), "infra", "nuclei")
    # The picks it offers are those that hold a template of its set, so no call asks nothing and none is kept from an operator.
    offered = data["inputs"]["checks"]["values"]
    for values in ([*offered, "info"], offered[:-1], ["all", "low", "medium", "high", "critical"][: 5 if name in ("kev-verify", "services") else 4]):
        with pytest.raises(profile.ProfileError, match="the picks that hold a template of its set" if values else "enum input checks needs values"):
            profile.validate(dict(data, inputs={**data["inputs"], "checks": {**data["inputs"]["checks"], "values": values}}), "infra", "nuclei")
    # The wrapper is the one reader of --set, so a file that runs nuclei itself, or anything else, is refused, or it
    # could name another set with nuclei's own -t while it keeps --set detect once.
    for binary in ("/opt/knight/bin/nuclei", "/usr/local/bin/python", "nuclei"):
        with pytest.raises(profile.ProfileError, match="runs the image's wrapper /opt/knight/scan.py"):
            profile.validate(dict(data, binary=binary), "infra", "nuclei")


def test_only_a_nuclei_profile_takes_ids_of_nucleis_checks():
    """The ids are held to the list of the set the profile names, and no other tool's profile names one."""
    data = yaml.safe_load((ROOT / "profiles" / "scout" / "nmap.yaml").read_text(encoding="utf-8"))
    with pytest.raises(profile.ProfileError, match="so only a nuclei profile takes one"):
        profile.validate({**data, "inputs": {**data["inputs"], "checks": {"type": "nuclei_checks", "values": ["all"], "default": "all"}}}, "scout", "nmap")


def test_a_profile_naming_an_unregistered_parser_fails_validate():
    # A misspelled parser passed load and failed only once the tool had run (parse.parse); the registry now refuses it here.
    data = yaml.safe_load((ROOT / "profiles" / "scout" / "nmap.yaml").read_text())
    for bad in ("nmap_xlm_v1", "rdap_json_v1", ["nmap_xml_v1"]):
        with pytest.raises(profile.ProfileError, match="is not a registered tool parser"):
            profile.validate(dict(data, parser=bad), "scout", "nmap")
    del data["parser"]
    profile.validate(data, "scout", "nmap")


def test_a_tool_profile_naming_an_osint_kind_parser_fails_validate(monkeypatch):
    planted = dataclasses.replace(parsers.REGISTRY["nmap_xml_v1"], name="osint_planted_v1", kind="osint")
    monkeypatch.setitem(parsers.REGISTRY, "osint_planted_v1", planted)
    data = yaml.safe_load((ROOT / "profiles" / "scout" / "nmap.yaml").read_text())
    with pytest.raises(profile.ProfileError, match="is not a registered tool parser"):
        profile.validate(dict(data, parser="osint_planted_v1"), "scout", "nmap")


# --- The osint lane's profiles are checked too ------------------
# The test below failed before its fix: profile.validate skipped the parser check for the osint lane.


def test_an_osint_profile_naming_a_tool_parser_or_a_typo_fails_validate():
    data = yaml.safe_load((ROOT / "profiles" / "osint" / "crtsh.yaml").read_text())
    refusal = "is not a registered osint parser"
    for bad in ("nmap_xml_v1", "crtsh_json_vq", ["crtsh_json_v1"]):
        with pytest.raises(profile.ProfileError, match=refusal):
            profile.validate(dict(data, parser=bad), "osint", "crtsh")
    profile.validate(data, "osint", "crtsh")
    # Every osint profile in the tree names a registered osint parser.
    for path in sorted((ROOT / "profiles" / "osint").glob("*.yaml")):
        assert profile.load("osint", path.stem).data["parser"] in parsers.REGISTRY


# --- no profile names a sensor parser ------
# The test below failed before its fix: falco_json_v1 was registered with kind tool, so every profile outside the osint
# lane could name it and send a tool's output into a run record field, and an osint profile was refused in other words.


def test_a_profile_naming_the_sensor_parser_is_refused_in_any_lane():
    refusal = "^its parser is a sensor parser, which reads a sensor's output, and no tool profile may name one$"
    lanes = set()
    for path in sorted((ROOT / "profiles").glob("*/*.yaml")):
        data = yaml.safe_load(path.read_text())
        if "parser" not in data:
            continue
        lanes.add(data["lane"])
        profile.validate(data, data["lane"], data["tool"])
        # The profile that records traffic is held to its one parser first, so it is refused in the words that name that one.
        words = f"names the parser {profile.RECORDING_PARSER}, " if profile.records_traffic(data) else refusal
        with pytest.raises(profile.ProfileError, match=words):
            profile.validate(dict(data, parser="falco_json_v1"), data["lane"], data["tool"])
    # The infra lane joins with nuclei's detect.
    # The ai lane joins with the canary-plant profiles, which name canary_plant_v1, the emulate lane with
    # the invoke-atomic run profile, which names invoke_atomic_v1, and the infra lane with
    # nuclei's three profiles, which name nuclei_jsonl_v1.
    # identity joined with jwt_tool's live profile, and the capture lane
    # with tshark's, which names tshark_v1, and cloud-audit with github-org's settings profile, which names
    # github_org_v1. The re lane joins with re-identify's identify, which names re_identify_v1, and cluster-audit with kubescape's
    # one profile, which names kubescape_json_v1.
    assert lanes == {"ai", "cloud-audit", "cluster-audit", "emulate", "infra", "identity", "capture", "mcp", "osint", "re", "scout", "web"}


@pytest.mark.parametrize("arg", ["--output", "-hc", "--health-check", "-ss=true", "-iv", "--ip-version=6", "-stream", "-ping", "-verify", "-dns-order"])
def test_a_naabu_flag_that_leaves_the_connect_scan_is_refused_in_any_spelling(arg):
    data = yaml.safe_load((ROOT / "profiles" / "scout" / "naabu.yaml").read_text())
    data["argv_by_profile"]["top100"] = data["argv_by_profile"]["top100"] + [arg]
    with pytest.raises(profile.ProfileError, match="is a forbidden flag"):
        profile.validate(data, "scout", "naabu")


def test_a_value_that_spells_a_flag_name_is_not_a_flag():
    data = yaml.safe_load((ROOT / "profiles" / "scout" / "naabu.yaml").read_text())
    data["forbidden_flags"] = data["forbidden_flags"] + ["c"]
    profile.validate(data, "scout", "naabu")  # -scan-type c: "c" is the value, not a flag


def test_a_port_list_floor_must_be_the_list_its_mode_scans():
    data = yaml.safe_load((ROOT / "profiles" / "scout" / "nmap.yaml").read_text())
    data["estimate"]["requests_at_least"]["top100"] = "ports"
    with pytest.raises(profile.ProfileError, match="or a port_list input, for each mode"):
        profile.validate(data, "scout", "nmap")


def test_a_list_scanning_mode_counts_its_list_never_a_fixed_number():
    data = yaml.safe_load((ROOT / "profiles" / "scout" / "nmap.yaml").read_text())
    data["estimate"]["requests_at_least"]["listed"] = 1
    with pytest.raises(profile.ProfileError, match="or a port_list input, for each mode"):
        profile.validate(data, "scout", "nmap")


@pytest.mark.parametrize("entry", ["--", "-", "---"])
def test_a_forbidden_flag_of_only_dashes_is_refused(entry):
    data = yaml.safe_load((ROOT / "profiles" / "scout" / "nmap.yaml").read_text())
    data["forbidden_flags"] = data["forbidden_flags"] + [entry]
    with pytest.raises(profile.ProfileError, match="not only dashes"):
        profile.validate(data, "scout", "nmap")


def test_naabu_takes_a_port_list_only_from_the_calls_typed_ports():
    # -p left the forbidden list when the `listed` mode came, so this holds what the ban held: no template names ports of
    # its own, joined on (-p80) or beside it (-p, "-"), and only that mode names any. -port-state names none: it says what refused.
    argv = profile.load("scout", "naabu").data["argv_by_profile"]
    named = {(mode, word, words[i + 1]) for mode, words in argv.items() for i, word in enumerate(words) if word.startswith("-p") and word != "-port-state"}
    # The one list a template writes itself is the common UDP ports, each named as one.
    [common] = [word for mode, _flag, word in named if mode == "udp_common"]
    assert all(port.startswith("u:") and port[2:].isdigit() for port in common.split(","))
    assert named == {("listed", "-p", "{inputs.ports}"), ("udp_listed", "-p", "{inputs.udp_ports}"), ("udp_common", "-p", common)}


@pytest.mark.parametrize("arg", ["--port", "-tp", "-ep", "-pf", "-ports-file"])
def test_naabu_never_takes_another_port_list(arg):
    data = yaml.safe_load((ROOT / "profiles" / "scout" / "naabu.yaml").read_text())
    data["argv_by_profile"]["top100"] = data["argv_by_profile"]["top100"] + [arg, "-"]
    with pytest.raises(profile.ProfileError, match="is a forbidden flag"):
        profile.validate(data, "scout", "naabu")


# --- a key written twice ---------------------------------------------------------


def test_a_profile_that_writes_a_key_twice_is_refused_with_both_lines(tmp_path):
    # PyYAML keeps the last of two and says nothing, so a person could read one forbidden_flags and Knight hold a tool
    # to another. Failed before: the file loaded with the second list.
    text = (ROOT / "profiles" / "scout" / "nmap.yaml").read_text(encoding="utf-8")
    first = next(n for n, one in enumerate(text.splitlines(), start=1) if one.startswith("forbidden_flags:"))
    folder = tmp_path / "profiles" / "scout"
    folder.mkdir(parents=True)
    (folder / "nmap.yaml").write_text(text.rstrip("\n") + '\nforbidden_flags: ["--proxies"]\n', encoding="utf-8")
    last = len(text.rstrip("\n").splitlines()) + 1
    with pytest.raises(profile.ProfileError) as refused:
        profile.load("scout", "nmap", root=tmp_path)
    said = str(refused.value)
    assert "no usable profile for scout/nmap: profiles/scout/nmap.yaml" in said and str(tmp_path) not in said, said
    assert f"line {last} writes the key 'forbidden_flags' again, which line {first} of the same mapping holds" in said, said


@pytest.mark.parametrize("text", ['a:\n  <<: {f: 1, f: 2}\n', 'a:\n  <<: [{f: 1}, {f: 2}]\n', "a: &a {f: 1}\nb: {<<: *a, f: 2}\n"],
                         ids=["doubled-inside", "a-list", "one-overridden"])
def test_the_reader_of_profiles_and_notes_takes_no_merge_key(text):
    # The doubled key inside a merge was never seen, and of two merged mappings the winner
    # changed with PyYAML 6.0.4.
    from knight import onekey

    with pytest.raises(onekey.NotOnce, match=r"line 2 writes a YAML merge key \(<<\)"):
        onekey.load(text)
    assert onekey.load('"<<": 1\nb: [1, {c: 2}]\n') == {"<<": 1, "b": [1, {"c": 2}]}


# --- a forbidden short flag with its value joined on ----------------------------------------
# Every test below but the long flag one failed before the fix: a flag list was compared with whole words, so `-o/tmp/x` passed a
# profile that forbids `-o`, though a tool that reads its flags the getopt way takes it as `-o /tmp/x`.


def _with_words(lane, name, words, forbid=()):
    """The data of profiles/<lane>/<name>.yaml with `words` at the end of its first template and `forbid` on its list."""
    data = yaml.safe_load((ROOT / "profiles" / lane / f"{name}.yaml").read_text(encoding="utf-8"))
    first = next(iter(data["argv_by_profile"].values()))
    first.extend(words)
    data["forbidden_flags"] = [*data["forbidden_flags"], *forbid]
    return data


@pytest.mark.parametrize("lane, name, arg, forbid", [
    ("web", "smugglex.scan", "-o/tmp/x", ()),
    ("web", "smugglex.scan", "-xhttp://192.0.2.1:3128", ()),
    ("web", "smugglex.scan", "-HX-Test:1", ()),
    ("web", "smugglex.scan", "-ko", ()),  # -k and -o in one word: it starts with -k
    ("scout", "nmap", "-oN/tmp/x", ()),
    ("scout", "nmap", "-iL/etc/hosts", ()),
    ("scout", "nmap", "-sCV", ()),  # nmap's -sC and -sV in one word
    ("scout", "naabu", "-r192.0.2.53", ()),
    ("scout", "nmap", "-Z/tmp/x", ("Z",)),  # an entry with no dash, and one letter behind two, are short flags too
    ("scout", "nmap", "-Z/tmp/x", ("--Z",)),
    ("scout", "nmap", "-Zed1", ("Zed",)),
])
def test_a_forbidden_short_flag_is_refused_with_its_value_joined_on(lane, name, arg, forbid):
    data = _with_words(lane, name, [arg], forbid)
    with pytest.raises(profile.ProfileError, match=f"^argument {re.escape(arg)} is a forbidden flag$"):
        profile.validate(data, lane, data["tool"])


def test_the_joined_form_is_refused_in_the_lookup_and_the_family_arguments():
    nmap = yaml.safe_load((ROOT / "profiles" / "scout" / "nmap.yaml").read_text(encoding="utf-8"))
    profile.validate(nmap, "scout", "nmap")
    lookup = dict(nmap, resolve_argv=[*nmap["resolve_argv"], "-oN/tmp/x"])
    with pytest.raises(profile.ProfileError, match="^argument -oN/tmp/x is a forbidden flag$"):
        profile.validate(lookup, "scout", "nmap")
    family = dict(nmap, family_args={"6": ["-6", "-oN/tmp/x"]})
    with pytest.raises(profile.ProfileError, match="^family_args 6 argument -oN/tmp/x is a forbidden flag$"):
        profile.validate(family, "scout", "nmap")


def test_the_joined_form_is_refused_in_the_arguments_an_input_adds():
    data = _with_words("web", "zap.active", [], ["-o"])
    profile.validate(data, "web", "zap")
    data["argv_when_set"]["seeds"].append("-o/tmp/x")
    with pytest.raises(profile.ProfileError, match="^argument -o/tmp/x is a forbidden flag$"):
        profile.validate(data, "web", "zap")


def test_a_long_flag_that_starts_with_a_forbidden_letter_passes():
    # Two dashes make a word a long flag, which never holds a short flag's value.
    profile.validate(_with_words("web", "smugglex.scan", ["--offline"]), "web", "smugglex")
    # A forbidden long flag takes its value after "=" or as the next word, so nothing joined to it is refused: nmap
    # forbids --data, and --data-length, which it also reads with one dash, is another flag.
    profile.validate(_with_words("scout", "nmap", ["-data-length"]), "scout", "nmap")


def test_naabu_keeps_its_rate_flag_beside_the_forbidden_r():
    # naabu reads its flags with Go's flag package, which joins no value to a flag, so -rate is never -r.
    data = yaml.safe_load((ROOT / "profiles" / "scout" / "naabu.yaml").read_text(encoding="utf-8"))
    assert "-r" in data["forbidden_flags"] and all("-rate" in argv for argv in data["argv_by_profile"].values())
    profile.validate(data, "scout", "naabu")
    profile.validate(_with_words("scout", "naabu", ["-rate=5"]), "scout", "naabu")
    # The word is let through whole, and only while the profile does not forbid it by name.
    for arg, forbid in (("-rates", ()), ("-rate5", ()), ("-rate", ("-rate",))):
        with pytest.raises(profile.ProfileError, match="is a forbidden flag$"):
            profile.validate(_with_words("scout", "naabu", [arg], forbid), "scout", "naabu")
    # So is -retries, and -r itself, the option that names other resolvers, stays refused, alone or with a value.
    for arg in ("-r", "-r=192.0.2.53", "-retrie", "-retries3"):
        with pytest.raises(profile.ProfileError, match="is a forbidden flag$"):
            profile.validate(_with_words("scout", "naabu", [arg]), "scout", "naabu")
    # And so is -port-state, which says what refused, while -port, which names what to scan, stays refused in every spelling.
    profile.validate(_with_words("scout", "naabu", ["-port-state"]), "scout", "naabu")
    for arg in ("-port", "--port", "-port=1-9", "-port1-9", "-port-stat", "-port-states", "-ports-file", "-ports-file=/etc/hosts"):
        with pytest.raises(profile.ProfileError, match="is a forbidden flag$"):
            profile.validate(_with_words("scout", "naabu", [arg]), "scout", "naabu")
    # No other tool has it.
    with pytest.raises(profile.ProfileError, match="^argument -rate is a forbidden flag$"):
        profile.validate(_with_words("scout", "nmap", ["-rate"], ["-r"]), "scout", "nmap")


def test_each_long_word_with_one_dash_is_one_a_profile_needs(monkeypatch):
    # An entry nothing needs is a hole with no reason, so each is a word its tool's profiles pass, refused without it.
    assert {tool: set(words) for tool, words in profile.ONE_DASH_LONG_FLAGS.items()} == {
        "naabu": {"-rate", "-retries", "-port-state", "-max-runtime", "-service-version", "-sV-probes", "-sV-fast", "-sV-timeout", "-sV-workers", "-udp-probes"},
        "nmap": {"-oX"}, "nmap-scripts": {"-oX"}}
    monkeypatch.setattr(profile, "ONE_DASH_LONG_FLAGS", {})
    refused = set()
    for path in sorted((ROOT / "profiles").glob("*/*.yaml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        try:
            profile.validate(data, data["lane"], data["tool"])
        except profile.ProfileError as exc:
            refused.add((path.name, str(exc)))
    assert refused == {("naabu.yaml", "argument -rate is a forbidden flag"), ("nmap.yaml", "argument -oX is a forbidden flag"),
                       *((f"nmap-scripts.{name}.yaml", "argument -oX is a forbidden flag") for name in ("look", "chosen", "fragile", "guest"))}


# --- flags that write a file, read one by name, or bring in another host ---------------------
# Read in the source of nmap 7.993 (nmap.cc) and naabu 2.7.0 (pkg/runner/options.go). Each test below failed before the
# fix but the last, which holds what still has to pass.


@pytest.mark.parametrize("arg", [
    "-o", "-o/tmp/x", "-oM", "-oM/tmp/x", "-oS", "-oS=/tmp/x", "-m", "-m/tmp/x", "-oX/tmp/x",  # write a file
    "-i", "-i/etc/hosts", "--servicedb", "--versiondb=/x", "--excludefile", "--script-args-file", "--script-help",  # read one
    "--script-updatedb",  # writes nmap's own list of scripts
    "--resolve-all", "--proxy", "-b", "-b192.0.2.9", "-sI", "--dns-servers=192.0.2.9", "--ip-options", "--ip-options=L 192.0.2.9",  # send to another host
])
def test_an_nmap_flag_that_touches_a_file_or_another_host_is_refused(arg):
    with pytest.raises(profile.ProfileError, match=f"^argument {re.escape(arg)} is a forbidden flag$"):
        profile.validate(_with_words("scout", "nmap", [arg]), "scout", "nmap")


@pytest.mark.parametrize("words", [["-sVC"], ["-sTC"], ["-sTCV"], ["-s", "C"], ["-s", "VC"]])
def test_nmap_scripts_are_refused_wherever_their_letter_stands_in_a_scan_flag(words):
    # nmap reads what is joined to -s as one letter per scan, and C runs its scripts. It takes no value from the next word,
    # so it refuses -s alone itself, and no profile has a use for it.
    refusal = f"argument {words[0]} is a forbidden flag$"
    with pytest.raises(profile.ProfileError, match=f"^{refusal}"):
        profile.validate(_with_words("scout", "nmap", words), "scout", "nmap")
    nmap = yaml.safe_load((ROOT / "profiles" / "scout" / "nmap.yaml").read_text(encoding="utf-8"))
    for other in (dict(nmap, resolve_argv=[*nmap["resolve_argv"], *words]), dict(nmap, family_args={"6": ["-6", *words]})):
        with pytest.raises(profile.ProfileError, match=refusal):
            profile.validate(other, "scout", "nmap")


def test_a_scan_flag_with_no_forbidden_letter_loads_and_only_nmap_reads_its_letters():
    profile.validate(_with_words("scout", "nmap", ["-sTV"]), "scout", "nmap")
    # naabu forbids -sn, and its -s is a flag of its own that takes the next word: c, a connect scan.
    profile.validate(_with_words("scout", "naabu", ["-s", "c"]), "scout", "naabu")


@pytest.mark.parametrize("name", ["replay.active", "replay.race", "replay.send"])
@pytest.mark.parametrize("arg", ["--trust", "--trust=/etc/hosts", "--proxy", "--proxy=http://192.0.2.9:3128"])
def test_a_replay_with_no_proxy_map_names_no_proxy_and_no_bundle(name, arg):
    # Only replay.request has the map; there both flags take a slot the harness fills.
    with pytest.raises(profile.ProfileError, match=f"^argument {re.escape(arg)} is a forbidden flag$"):
        profile.validate(_with_words("web", name, [arg]), "web", "replay")


@pytest.mark.parametrize("words", [["-oX", "/tmp/x"], ["-oX=/tmp/x"], ["-oX=-"], ["--oX", "-"], ["-oX"]])
def test_nmaps_xml_goes_to_standard_output_alone(words):
    # nmap passes -oX, which writes the file named after it, and "-" is its word for standard output.
    nmap = yaml.safe_load((ROOT / "profiles" / "scout" / "nmap.yaml").read_text(encoding="utf-8"))
    refusal = "^nmap takes -oX as a word of its own with - right after it, in every list of arguments$"
    listed = copy.deepcopy(nmap)
    listed["argv_by_profile"]["listed"].extend(words)
    with pytest.raises(profile.ProfileError, match=refusal):
        profile.validate(listed, "scout", "nmap")
    for other in (dict(nmap, resolve_argv=[*nmap["resolve_argv"], *words]), dict(nmap, family_args={"6": ["-6", *words]})):
        with pytest.raises(profile.ProfileError, match=refusal):
            profile.validate(other, "scout", "nmap")


@pytest.mark.parametrize("lane, name, words, flag", [
    ("scout", "naabu", ["-host", "192.0.2.9"], "-host"),
    ("scout", "naabu", ["-host=192.0.2.9"], "-host"),
    ("scout", "naabu", ["--host=192.0.2.9"], "-host"),
    ("web", "scrapling.fetch", ["--address", "192.0.2.9"], "--address"),
    ("web", "scrapling.fetch", ["--address=192.0.2.9"], "--address"),
    ("web", "scrapling.fetch", ["--addr=192.0.2.9"], "--address"),  # argparse reads a flag cut short
    ("web", "smugglex.scan", ["--host-header=www.example.com"], "--host-header"),
    ("web", "smugglex.scan", ["--address", "{target}"], "--address"),
    # The name the site is asked under, the address a source or a proxy is asked at, and what a source is asked about.
    ("web", "replay.send", ["--host-header=www.example.com"], "--host-header"),
    ("web", "replay.race", ["--host-header", "www.example.com"], "--host-header"),
    ("web", "replay.request", ["--host-h", "www.example.com"], "--host-header"),
    ("web", "replay.request", ["--proxy=http://192.0.2.9:3128"], "--proxy"),
    ("web", "signin.account", ["--host-header=www.example.com"], "--host-header"),
    ("web", "confirm.bearer", ["--host-header=www.example.com"], "--host-header"),
    ("web", "zap.active", ["--oast-listener=192.0.2.9"], "--oast-listener"),
    ("ai", "garak.fixed-probes", ["--host-header=www.example.com"], "--host-header"),
    ("ai", "pyrit.pair", ["--host-header", "www.example.com"], "--host-header"),
    ("mcp", "mcp-scan.inspect", ["--server-name=www.example.com"], "--server-name"),
    ("osint", "crtsh", ["--url=https://www.example.com/"], "--url"),
    ("osint", "crtsh", ["--subject", "www.example.com"], "--subject"),
    ("osint", "shodan", ["--broker=http://192.0.2.9:1"], "--broker"),
])
def test_the_flag_that_names_the_target_is_given_once(lane, name, words, flag):
    data = _with_words(lane, name, words)
    with pytest.raises(profile.ProfileError, match=f"^{flag} names the target, so a command line gives it once, whole, before its slot$"):
        profile.validate(data, lane, data["tool"])


def test_a_second_target_is_refused_in_the_lookup_and_in_what_a_family_or_an_input_adds():
    refusal = "names the target, so a command line gives it once"
    for words in (["-host", "192.0.2.9"], ["-host=192.0.2.9"]):
        naabu = yaml.safe_load((ROOT / "profiles" / "scout" / "naabu.yaml").read_text(encoding="utf-8"))
        naabu["family_args"]["6"].extend(words)
        with pytest.raises(profile.ProfileError, match=refusal):
            profile.validate(naabu, "scout", "naabu")
        # The command that looks a name up is read too. No shipped one passes its name after a flag, so this one is made up.
        naabu["family_args"]["6"], naabu["resolve_argv"] = [], ["naabu", "-host", "{target}"]
        profile.validate(naabu, "scout", "naabu")
        naabu["resolve_argv"].extend(words)
        with pytest.raises(profile.ProfileError, match=refusal):
            profile.validate(naabu, "scout", "naabu")
    for words in (["--address", "192.0.2.9"], ["--address=192.0.2.9"]):
        zap = _with_words("web", "zap.active", [])
        zap["argv_when_set"]["seeds"].extend(words)
        with pytest.raises(profile.ProfileError, match=refusal):
            profile.validate(zap, "web", "zap")


def test_every_slot_a_shipped_profile_names_a_site_or_a_subject_by_is_a_target_slot():
    # A slot of a new family is caught here by its last word, so the flag before it is held to once as well.
    named = {arg for path in (ROOT / "profiles").glob("*/*.yaml") for data in [yaml.safe_load(path.read_text(encoding="utf-8"))]
             for argv in (*data["argv_by_profile"].values(), *data.get("argv_when_set", {}).values(), data.get("resolve_argv", []))
             for arg in argv if re.fullmatch(r"\{([a-z_]+\.)?(resolved_[a-z]+|target|host_header|server_name|url|subject|oast_listener)\}", arg)}
    assert named == set(profile.TARGET_SLOTS)


def test_every_shipped_profile_loads_and_nmap_keeps_its_xml_and_its_scan_flags():
    for path in sorted((ROOT / "profiles").glob("*/*.yaml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        profile.validate(data, data["lane"], data["tool"])
    nmap = profile.load("scout", "nmap")
    for argv in (*nmap.data["argv_by_profile"].values(), nmap.data["resolve_argv"]):
        assert argv[argv.index("-oX") + 1] == "-"
    profile.validate(_with_words("scout", "nmap", ["--open", "--max-retries", "2", "-T3"]), "scout", "nmap")


def test_a_profile_can_pass_its_own_timeout_to_its_tool():
    # The crawler stops a margin before this timeout, so Knight never has to kill it (containers/crawler/crawl.py).
    from knight import profile as p

    prof = p.load("web", "scrapling", catalog_profile="fetch")
    argv = prof.argv({"scheme": "http", "port": 3000}, {"target": "a.lab.test", "limits.requests_per_second_per_target": "5"})
    assert argv[argv.index("--timeout") + 1] == str(prof.timeout_seconds) == "900"
    assert "timeout_seconds" in p.KNOWN_SLOTS


# --- The port an osint call is judged on ----------------------------------------
# The test below failed before its fix.


def test_profile_egress_fields_gives_an_osint_call_its_port(tmp_path):
    # An osint source has no profile with a port input; its port is the catalog's egress_port, which the gate
    # reads too, so every caller that asks the gate about a lookup hands it the port the guard opens.
    for tool in ("crtsh", "rdap", "mail_posture"):
        assert profile.egress_fields("osint", tool, None, {}) == {"egress_port": 443}
    assert profile.egress_fields("osint", "no_such_source", None, {}) == {}
    # A catalog with no port for a source gives the call none, and the gate refuses it.
    root = tmp_path / "root"
    (root / "catalog").mkdir(parents=True)
    doc = yaml.safe_load((ROOT / "catalog" / "tools.yaml").read_text())
    doc["catalog"]["tools"]["crtsh"]["osint"].pop("egress_port", None)
    (root / "catalog" / "tools.yaml").write_text(yaml.safe_dump(doc))
    assert profile.egress_fields("osint", "crtsh", None, {}, root=root) == {}


def test_planned_class_reads_the_catalog_as_the_gate_does_and_gives_nothing_for_a_call_it_cannot_read(tmp_path):
    # The planner places identity exploit work on knight-net by the call's class, and
    # the preflight and `knight gate check` load no profile of their own, so they read the class here from the catalog,
    # as gate.rego's catalog_class reads it and as egress_fields reads an osint port. A call this cannot read gets "",
    # which plans lanes, where the gate refuses identity exploit work: a slip fails closed. Failed before: no
    # planned_class.
    assert profile.planned_class("zap", "active") == "exploit"
    assert profile.planned_class("zap", "baseline") == "scan"
    assert profile.planned_class("nmap", None) == "recon"
    # The catalog's row, read before any jwt_tool profile file exists.
    assert (profile.planned_class("jwt_tool", "live"), profile.planned_class("jwt_tool", "offline")) == ("exploit", "analyze")
    # A profile the tool does not list, none named for a tool that lists some, one named for a tool that lists none,
    # a tool the catalog does not hold, and names that are not strings.
    for tool, name in (("zap", "no-such-profile"), ("zap", None), ("nmap", "top100"), ("no_such_tool", None),
                       (None, None), (["zap"], "active")):
        assert profile.planned_class(tool, name) == ""
    # A catalog that cannot be read gives nothing either.
    (tmp_path / "catalog").mkdir()
    (tmp_path / "catalog" / "tools.yaml").write_text("catalog: [unclosed\n")
    assert profile.planned_class("zap", "active", root=tmp_path) == ""
    assert profile.planned_class("zap", "active", root=tmp_path / "none") == ""
    # As the gate's catalog_class reads a row: a `profiles` key holding anything but false gives the class of the
    # profile named alone, so a null, empty or list one gives no class, never the tool's own; false gives the tool's
    # own to a call naming no profile; and a tool whose status the gate does not run (tool_runnable) has no class.
    # Failed before: null and a list gave the tool's
    # class, and so did a proposed tool.
    rows = {"null": "null", "empty": "{}", "list": "[live]", "true": "true", "false": "false"}
    (tmp_path / "catalog" / "tools.yaml").write_text("catalog:\n  tools:\n" + "".join(
        f"    p_{name}:\n      status: current\n      class: exploit\n      profiles: {value}\n" for name, value in rows.items())
        + "    p_proposed:\n      status: proposed\n      class: exploit\n      profiles: false\n"
        + "    p_deprecated:\n      status: deprecated\n      class: exploit\n      profiles: false\n")
    for name in ("null", "empty", "list", "true"):
        assert (profile.planned_class(f"p_{name}", None, root=tmp_path), profile.planned_class(f"p_{name}", "live", root=tmp_path)) == ("", "")
    assert (profile.planned_class("p_false", None, root=tmp_path), profile.planned_class("p_false", "live", root=tmp_path)) == ("exploit", "")
    assert (profile.planned_class("p_proposed", None, root=tmp_path), profile.planned_class("p_deprecated", None, root=tmp_path)) == ("", "exploit")


# --- the sha256 input and the output manifest -----------------------------------

PIN = "a" * 64


def _nmap():
    return yaml.safe_load((ROOT / "profiles" / "scout" / "nmap.yaml").read_text())


def _hashed(cap=4096):
    """nmap's profile with a sha256 input, `wordlist`, passed in every template so args_sha256 binds it."""
    data = _nmap()
    data["inputs"]["wordlist"] = {"type": "sha256", "max_bytes": cap}
    for argv in data["argv_by_profile"].values():
        argv.insert(-1, "{inputs.wordlist}")
    return data


def test_a_sha256_input_needs_a_cap():
    for cap in (None, 0, -1, True, "10", 1.5):
        data = _hashed()
        data["inputs"]["wordlist"] = {"type": "sha256"} | ({} if cap is None else {"max_bytes": cap})
        with pytest.raises(profile.ProfileError, match="sha256 input wordlist needs a whole-number max_bytes of at least 1"):
            profile.validate(data, "scout", "nmap")
    profile.validate(_hashed(1), "scout", "nmap")


@pytest.mark.parametrize("cap", [container.MAX_OUTPUT + 1, 2**63 - 1, 2**64], ids=["one-over", "near-2-to-the-63", "2-to-the-64"])
def test_a_sha256_input_cap_over_the_ceiling_is_refused(cap):
    # The harness reads at most the cap plus one byte of a member, so a cap with no bound could overflow that read.
    with pytest.raises(profile.ProfileError, match=f"sha256 input wordlist needs a max_bytes of at most {container.MAX_OUTPUT}"):
        profile.validate(_hashed(cap), "scout", "nmap")
    profile.validate(_hashed(container.MAX_OUTPUT), "scout", "nmap")


def _captured(cap=4096):
    """nmap's profile as one of the capture lane that reads a stored capture, `capture`, passed in every template."""
    data = _hashed(cap)
    data["lane"] = "capture"
    data["inputs"]["capture"] = {**data["inputs"].pop("wordlist"), "type": "capture_ref"}
    data["argv_by_profile"] = {mode: ["{inputs.capture}" if arg == "{inputs.wordlist}" else arg for arg in argv]
                               for mode, argv in data["argv_by_profile"].items()}
    return data


def test_a_capture_ref_needs_a_wrapped_profile_a_cap_no_default_and_its_slot_in_every_template():
    # Each case failed before: no profile took a capture_ref input.
    def refused(change, words):
        data = _captured()
        change(data)
        with pytest.raises(profile.ProfileError, match=re.escape(words)):
            profile._validate_capture_ref(data, "capture")

    profile._validate_capture_ref(_captured(), "capture")
    profile._validate_capture_ref(_captured(profile.MAX_CAPTURE_BYTES), "capture")
    for cap in (None, 0, -1, True, "10", 1.5, profile.MAX_CAPTURE_BYTES + 1):
        refused(lambda d, cap=cap: d["inputs"]["capture"].update(max_bytes=cap), f"needs a whole-number max_bytes from 1 to {profile.MAX_CAPTURE_BYTES}")
    refused(lambda d: d["inputs"]["capture"].pop("max_bytes"), "needs a whole-number max_bytes")
    refused(lambda d: d["inputs"]["capture"].update(default="0" * 64), "takes no default; the call names the capture")
    refused(lambda d: d.pop("output"), "needs a profile that declares output")
    refused(lambda d: d["inputs"].update(second=dict(d["inputs"]["capture"])), "at most one capture_ref input")
    for mode in _captured()["argv_by_profile"]:
        refused(lambda d, mode=mode: d["argv_by_profile"][mode].remove("{inputs.capture}"), "must be passed in every argument template")
    # Another lane takes none, and validate itself asks this check.
    data = _hashed()
    data["inputs"]["wordlist"]["type"] = "capture_ref"
    with pytest.raises(profile.ProfileError, match="only in the capture lane"):
        profile.validate(data, "scout", "nmap")
    # The cap is the most the capture parser reads, so every capture a record names can be handed over.
    assert profile.MAX_CAPTURE_BYTES == parse.MAX_INPUT
    # The value is a hash and nothing else, as a sha256 input's is.
    prof = profile.Profile(_captured())
    assert prof.values({"capture": "a" * 64})["capture"] == "a" * 64
    for value in ("A" * 64, "a" * 63, "a" * 64 + "\n", "../evidence/x", 7, None):
        with pytest.raises(profile.ProfileError, match="is not a SHA-256: 64 lower-case hex digits"):
            prof.values({"capture": value})


def test_the_sha256_input_ceiling_is_the_output_ceiling():
    # container.py imports profile.py, so profile.py keeps its own copy of the value; this holds the two equal.
    assert profile.MAX_INPUT_BYTES == container.MAX_OUTPUT


def test_a_sha256_input_takes_no_default():
    # The call names the hash of the member it hands over; a profile cannot pin one for it.
    data = _hashed()
    data["inputs"]["wordlist"]["default"] = PIN
    with pytest.raises(profile.ProfileError, match="sha256 input wordlist takes no default"):
        profile.validate(data, "scout", "nmap")


def test_a_sha256_input_must_be_passed_in_every_template():
    data = _hashed()
    data["argv_by_profile"]["top1000"].remove("{inputs.wordlist}")
    with pytest.raises(profile.ProfileError, match=r"sha256 input wordlist must be passed in every argument template"):
        profile.validate(data, "scout", "nmap")


@pytest.mark.parametrize("value", [PIN.upper(), PIN[:63], PIN + "\n", PIN + "a", "g" * 64, None, 7, [PIN]], ids=["upper", "short", "newline", "long", "not-hex", "missing", "int", "list"])
def test_a_sha256_value_is_64_lower_case_hex_in_full(value):
    data = _hashed()
    profile.validate(data, "scout", "nmap")
    inputs = {"port_profile": "top100"} | ({} if value is None else {"wordlist": value})
    with pytest.raises(profile.ProfileError, match="wordlist .* is not a SHA-256: 64 lower-case hex digits"):
        profile.Profile(data).values(inputs)
    assert profile.Profile(data).values({"port_profile": "top100", "wordlist": PIN})["wordlist"] == PIN


def test_args_sha256_changes_with_the_pinned_hash():
    data = _hashed()
    profile.validate(data, "scout", "nmap")
    prof = profile.Profile(data)
    # The slots run.py fills before it hashes: everything but the resolved address.
    slots = {"target": "juice-shop.lab.test", "limits.requests_per_second_per_target": "50"}
    digests = []
    for pin in (PIN, "b" * 64):
        argv = prof.argv({"port_profile": "top100", "wordlist": pin}, slots)
        assert pin in argv and "{resolved_ip}" in argv
        digests.append(profile.args_sha256(argv))
    assert digests[0] != digests[1]


def test_a_profile_may_declare_its_output_members():
    # From nmap's profile with no `output` key, whatever the shipped one declares.
    data = {key: value for key, value in _nmap().items() if key != "output"}
    assert profile.Profile(data).output_manifest is None
    data["output"] = {"scan.xml": {"max_bytes": 1024}}
    profile.validate(data, "scout", "nmap")
    assert profile.Profile(data).output_manifest == {"scan.xml": 1024}
    # Without a parser a tool still declares exactly one: the in-image wrapper fills one member from its stdout
    # (wire.MEMBERS), so a second member could never arrive and every call would fail as `count`.
    del data["parser"]
    data["output"] = {"b-2.txt": {"max_bytes": 2}}
    profile.validate(data, "scout", "nmap")
    assert profile.Profile(data).output_manifest == {"b-2.txt": 2}


@pytest.mark.parametrize("count", [2, 3, 64])
def test_a_profile_declaring_other_than_one_output_member_is_refused_at_load(count):
    data = _nmap()
    del data["parser"]
    data["output"] = {f"m{i}": {"max_bytes": 1} for i in range(count)}
    with pytest.raises(profile.ProfileError, match="declares exactly one output member: the in-image wrapper fills one member from the tool's stdout"):
        profile.validate(data, "scout", "nmap")


@pytest.mark.parametrize(
    "output",
    [
        {},
        [],
        "scan.xml",
        {"Scan.xml": {"max_bytes": 1}},
        {".scan": {"max_bytes": 1}},
        {"-scan": {"max_bytes": 1}},
        {"scan/xml": {"max_bytes": 1}},
        {"scan\n": {"max_bytes": 1}},
        {"": {"max_bytes": 1}},
        {"a" * 65: {"max_bytes": 1}},
        {"scan.xml": {"max_bytes": 0}},
        {"scan.xml": {"max_bytes": -1}},
        {"scan.xml": {"max_bytes": True}},
        {"scan.xml": {"max_bytes": "10"}},
        {"scan.xml": {}},
        {"scan.xml": 10},
        {"scan.xml": {"max_bytes": 1, "kind": "xml"}},
        {f"m{i}": {"max_bytes": 1} for i in range(65)},
    ],
)
def test_a_bad_output_manifest_is_refused(output):
    data = _nmap()
    del data["parser"]
    data["output"] = output
    with pytest.raises(profile.ProfileError, match="output"):
        profile.validate(data, "scout", "nmap")


def _naabu():
    return yaml.safe_load((ROOT / "profiles" / "scout" / "naabu.yaml").read_text())


def test_only_naabus_output_member_may_be_marked_may_be_empty():
    # A run that finds nothing writes nothing, so naabu's member may arrive as an empty frame (frames.py, version 2);
    # every other tool's member must carry a body. Zeek's parse is not one: its script always ends with a
    # last row of its own, so an empty answer is a broken one.
    assert profile.MAY_BE_EMPTY_TOOLS == frozenset({"scout/naabu"})
    assert profile.load("capture", "zeek").may_be_empty == frozenset()
    data = _naabu()
    data["output"] = {"ports.json": {"max_bytes": 1024, "may_be_empty": True}}
    profile.validate(data, "scout", "naabu")
    assert profile.Profile(data).output_manifest == {"ports.json": 1024}
    assert profile.Profile(data).may_be_empty == frozenset({"ports.json"})
    data["output"] = {"ports.json": {"max_bytes": 1024}}
    profile.validate(data, "scout", "naabu")
    assert profile.Profile(data).may_be_empty == frozenset()
    assert profile.Profile(_nmap()).may_be_empty == frozenset()
    for bad in ("yes", 1, False, None):
        data["output"] = {"ports.json": {"max_bytes": 1024, "may_be_empty": bad}}
        with pytest.raises(profile.ProfileError, match="output member ports.json may_be_empty must be true"):
            profile.validate(data, "scout", "naabu")
    nmap = _nmap()
    nmap["output"] = {"scan.xml": {"max_bytes": 1024, "may_be_empty": True}}
    with pytest.raises(profile.ProfileError, match=r"only scout/naabu may mark an output member may_be_empty, not scout/nmap"):
        profile.validate(nmap, "scout", "nmap")


def test_a_parsed_profile_declares_one_output_member():
    # The parser gets the one verified member, so no rule picks among several.
    data = _nmap()
    data["output"] = {"a": {"max_bytes": 1}, "b": {"max_bytes": 1}}
    with pytest.raises(profile.ProfileError, match="a profile with a parser declares exactly one output member"):
        profile.validate(data, "scout", "nmap")


# What the shipped scout profiles declare: the member's name and whether it may arrive empty.
SCOUT_MEMBERS = {"nmap": ("scan.xml", False), "naabu": ("ports.jsonl", True)}


def test_the_shipped_scout_profiles_declare_a_member_the_call_cap_allows():
    # nmap and naabu build images that carry the in-image wrapper, and each declares the one member it fills from the
    # tool's stdout, so their calls run under the wrapper. The member's cap and its framing fit what Knight keeps of the
    # call (binding.output_cap over the catalog's max_output_mb), so no call is refused before its tool starts. Only
    # naabu's member may arrive empty: a sweep that finds nothing writes nothing.
    from knight import binding, images, run, tools

    catalog = tools.catalog()
    for tool, (name, empty) in SCOUT_MEMBERS.items():
        prof = profile.load("scout", tool)
        assert prof.data["build"] in images.WRAPPED
        manifest = prof.output_manifest
        assert manifest is not None and list(manifest) == [name], tool
        assert prof.may_be_empty == (frozenset({name}) if empty else frozenset()), tool
        keep = binding.output_cap({"limits": {"max_output_mb": binding.max_output_mb(tool, catalog[tool])}})
        assert run.check_output_manifest(prof, keep) is None, tool
    # Two other shipped profiles declare a member. ZAP's API scan, whose definition reaches active.py as an
    # input frame and whose report is the one member it fills. It builds from zap-active, the active scan's folder.
    declared = {path.relative_to(ROOT / "profiles").as_posix() for path in sorted((ROOT / "profiles").rglob("*.yaml"))
                if "output" in (yaml.safe_load(path.read_text(encoding="utf-8")) or {})}
    # re-identify's record of a binary, Ghidra's export and REA's two, its overview and the files it takes out of a package, are four more.
    # And the capture profile, whose recording is the one member its image's wrapper fills, and Zeek's
    # parse profile, whose rows are.
    assert declared == {"capture/tshark.yaml", "capture/zeek.yaml", "cluster-audit/kubescape.yaml", "identity/directory-paths.yaml", "re/ghidra.export.yaml", "re/re-identify.identify.yaml", "re/rea.static.yaml", "re/rea.unpack.yaml", "scout/nmap.yaml", "scout/naabu.yaml", "web/zap.api.yaml",
                        *(f"scout/nmap-scripts.{name}.yaml" for name in ("look", "chosen", "fragile", "guest"))}
    api = profile.load("web", "zap", catalog_profile="api")
    assert api.data["build"] == "zap-active" and list(api.output_manifest or {}) == ["report.json"] and api.may_be_empty == frozenset()


# --- The isolation class ---------------------------------------------
# The tests below failed before the profile read the class.


def _profile_root(tmp_path: Path, isolation) -> Path:
    """A root holding nmap's profile file with `isolation` set to this value."""
    data = _nmap()
    data["isolation"] = isolation
    (tmp_path / "profiles" / "scout").mkdir(parents=True)
    (tmp_path / "profiles" / "scout" / "nmap.yaml").write_text(yaml.safe_dump(data), encoding="utf-8")
    return tmp_path


@pytest.mark.parametrize("value", ["kata", "", "RUNC", "gvisor ", 0, True, None, ["runc"], {"class": "runc"}])
def test_an_unknown_isolation_class_is_refused_at_load(tmp_path, value):
    with pytest.raises(profile.ProfileError, match=r"^isolation .* must be one of runc, gvisor and vm"):
        profile.load("scout", "nmap", _profile_root(tmp_path, value))


@pytest.mark.parametrize("value", ["kata", "", "RUNC", 0, None, ["runc"]])
def test_the_isolation_refusal_names_the_value_it_refused(tmp_path, value):
    # The refusal prints the value as the file gave it, so a misspelt class is found from the message alone.
    with pytest.raises(profile.ProfileError) as refused:
        profile.load("scout", "nmap", _profile_root(tmp_path, value))
    assert str(refused.value) == f"isolation {value!r} must be one of runc, gvisor and vm"


def test_a_profile_with_no_isolation_reads_runc(tmp_path):
    shipped = profile.load("scout", "nmap")
    assert "isolation" not in shipped.data
    assert shipped.isolation == profile.DEFAULT_ISOLATION == "runc"
    assert profile.ISOLATION_CLASSES == ("runc", "gvisor", "vm")
    # vm and gvisor parse; the run loop's class check (container.class_refusal, in run.execute) refuses vm as
    # unavailable and every gvisor call, since the loop's tool specs are guarded.
    for name in profile.ISOLATION_CLASSES:
        assert profile.load("scout", "nmap", _profile_root(tmp_path / name, name)).isolation == name


# --- The osint lane takes runc only ----------------------------------------------------
# The test below failed before profile.validate refused a class other than runc in the osint lane.


def _osint_root(tmp_path: Path, tool: str, isolation) -> Path:
    """A root holding the osint lane's profile file for `tool` with `isolation` set to this value."""
    data = yaml.safe_load((ROOT / "profiles" / "osint" / f"{tool}.yaml").read_text())
    data["isolation"] = isolation
    (tmp_path / "profiles" / "osint").mkdir(parents=True)
    (tmp_path / "profiles" / "osint" / f"{tool}.yaml").write_text(yaml.safe_dump(data), encoding="utf-8")
    return tmp_path


@pytest.mark.parametrize("tool", ["crtsh", "rdap", "mail_posture"])
def test_an_osint_profile_takes_no_class_but_runc(tmp_path, tool):
    # The osint lane runs every source's fetcher under runc and judges no class (osint.py), so a class an osint
    # profile named would be hashed into exec_sha256 and recorded for a container that never ran under it: load
    # refuses it. runc, named or left out, still loads, and an unknown class keeps its own refusal.
    assert profile.load("osint", tool).isolation == "runc"
    assert profile.load("osint", tool, _osint_root(tmp_path / "runc", tool, "runc")).isolation == "runc"
    for name in ("gvisor", "vm"):
        with pytest.raises(profile.ProfileError) as refused:
            profile.load("osint", tool, _osint_root(tmp_path / name, tool, name))
        assert str(refused.value) == f"isolation {name!r} is refused in the osint lane, which runs every source under runc"
    with pytest.raises(profile.ProfileError, match=r"^isolation 'kata' must be one of runc, gvisor and vm$"):
        profile.load("osint", tool, _osint_root(tmp_path / "kata", tool, "kata"))


@pytest.mark.parametrize("name", ["gvisor", "vm"])
@pytest.mark.parametrize("lane", ["scout", "web"])
def test_a_class_above_runc_is_refused_in_the_osint_lane_alone(lane, name):
    # profile.validate's runc rule is the osint lane's alone: a scout or web profile may name gvisor or vm at load,
    # and the run loop judges the class there (container.class_refusal), so the rule widened to another lane refuses
    # a profile it should load.
    file = {"scout": "nmap", "web": "zap.baseline"}[lane]
    data = yaml.safe_load((ROOT / "profiles" / lane / f"{file}.yaml").read_text())
    profile.validate(dict(data, isolation=name), lane, data["tool"])
    osint = yaml.safe_load((ROOT / "profiles" / "osint" / "rdap.yaml").read_text())
    with pytest.raises(profile.ProfileError, match="refused in the osint lane"):
        profile.validate(dict(osint, isolation=name), "osint", "rdap")


# --- A seccomp key is a plain name on a runc profile ----------------------------
# The test below failed before profile.validate read the key: any value loaded, on any class.


def test_a_seccomp_key_is_a_plain_name_on_a_runc_profile():
    data = yaml.safe_load((ROOT / "profiles" / "web" / "zap.baseline.yaml").read_text())
    assert profile.Profile(data).seccomp is None
    profile.validate(dict(data, seccomp="zap-active"), "web", "zap")
    assert profile.Profile(dict(data, seccomp="zap-active")).seccomp == "zap-active"
    profile.validate(dict(data, seccomp="zap-active", isolation="runc"), "web", "zap")
    for value in ("", "../zap-active", "zap-active.json", "/etc/seccomp", "ZAP", None, 1, ["zap-active"]):
        with pytest.raises(profile.ProfileError) as refused:
            profile.validate(dict(data, seccomp=value), "web", "zap")
        assert str(refused.value) == f"seccomp {value!r} must name a file of sandbox/seccomp/ by its plain name, such as zap-active"
    # The file is passed to runc; gVisor and a virtual machine (VM) filter system calls their own way.
    for name in ("gvisor", "vm"):
        with pytest.raises(profile.ProfileError) as refused:
            profile.validate(dict(data, seccomp="zap-active", isolation=name), "web", "zap")
        assert str(refused.value) == f"seccomp is for a runc profile, and this one names isolation {name!r}"


# --- A profile serves family 6 only when it names its family 6 arguments ---------------------------------
# Each test below failed before its fix.

SLOTS = {"target": "juice-shop.lab.test", "limits.requests_per_second_per_target": "50"}


def _plain_sha256(argv: list[str]) -> str:
    return hashlib.sha256(json.dumps(argv, separators=(",", ":")).encode()).hexdigest()


def test_a_family_4_call_keeps_its_argv_and_args_sha256():
    # A family 4 call hashes the bytes an older Knight hashed, so no signed approval or batch item of an IPv4 call
    # moves (a standing entry holds no args_sha256); the digests below were taken from the code before the change. naabu's was
    # taken again when its command came to name -port-state, which is another command and wants another signature.
    nmap, naabu = profile.load("scout", "nmap"), profile.load("scout", "naabu")
    for prof, digest in ((nmap, "5bc8262866e399acffdb4f5db99e26ac39ad2fa1f4e6f13308000f9735ea2d31"), (naabu, "d4539e51be555f9998076c1e3d96ba88389dabcf50d6f2e8b15e77d4ac834a15")):
        plain = profile.fill(list(prof.data["argv_by_profile"]["top100"]), {**SLOTS, "timeout_seconds": str(prof.timeout_seconds)})
        argv = prof.argv({"port_profile": "top100"}, SLOTS, family=4)
        assert argv == prof.argv({"port_profile": "top100"}, SLOTS) == plain
        assert prof.template({"port_profile": "top100"}, family=4) == list(prof.data["argv_by_profile"]["top100"])
        assert profile.args_sha256(argv) == profile.args_sha256(argv, family=4) == _plain_sha256(argv) == digest
    assert nmap.resolve_argv("juice-shop.lab.test", family=4) == nmap.resolve_argv("juice-shop.lab.test") == ["nmap", "-sL", "-n", "-oX", "-", "juice-shop.lab.test"]


def test_an_ipv6_call_runs_nmap_with_dash_6_in_every_mode():
    # nmap reads an IPv6 address only under -6; without it a family 6 scan of the approved address fails. naabu reads
    # both families by default (-iv 4,6), so its family 6 arguments are none.
    nmap = profile.load("scout", "nmap")
    for mode in nmap.data["argv_by_profile"]:
        inputs = {"port_profile": mode} | ({"ports": [80]} if mode == "listed" else {})
        four = nmap.argv(inputs, SLOTS)
        assert nmap.argv(inputs, SLOTS, family=6) == ["nmap", "-6", *four[1:]]
        assert nmap.template(inputs, family=6) == ["nmap", "-6", *nmap.template(inputs)[1:]]
    naabu = profile.load("scout", "naabu")
    assert naabu.argv({"port_profile": "top100"}, SLOTS, family=6) == naabu.argv({"port_profile": "top100"}, SLOTS)
    assert nmap.serves(6) and naabu.serves(6) and nmap.serves(4)


def test_the_list_scan_of_a_family_6_lookup_carries_dash_6():
    # A lab name looked up for a family 6 call is listed under -6, so nmap asks Docker's resolver for its AAAA record.
    nmap = profile.load("scout", "nmap")
    assert nmap.resolve_argv("juice-shop.lab.test", family=6) == ["nmap", "-6", "-sL", "-n", "-oX", "-", "juice-shop.lab.test"]


def test_a_profile_without_family_6_arguments_does_not_serve_family_6():
    # The web and OSINT profiles have no IPv6 proof yet, so they name no family 6 arguments, and a family 6 call to one
    # is refused by the run loop as untested. Their command lines read as for family 4.
    for lane, tool, catalog_profile in (("web", "zap", "baseline"), ("web", "scrapling", "fetch"), ("web", "replay", "request"), ("osint", "rdap", None)):
        prof = profile.load(lane, tool, catalog_profile=catalog_profile)
        assert prof.serves(4) and not prof.serves(6)
    with pytest.raises(profile.ProfileError, match="address family 5 is not 4 or 6"):
        profile.load("scout", "nmap").template({"port_profile": "top100"}, family=5)
    with pytest.raises(profile.ProfileError, match="address family 5 is not 4 or 6"):
        profile.args_sha256(["nmap"], family=5)


def test_an_approval_hash_for_one_family_never_matches_the_other():
    # approval.BOUND and batch.BOUND hold no family, and naabu's command line is the same in both, so a family 4
    # approval covered a family 6 call. A family 6 hash starts with a marker no template can start with, since every
    # template starts with its tool's name, for every profile and every mode.
    fours, sixes = set(), set()
    for path in sorted((ROOT / "profiles").glob("*/*.yaml")):
        data = yaml.safe_load(path.read_text())
        prof = profile.Profile(data)
        for argv in data["argv_by_profile"].values():
            fours.add(profile.args_sha256(list(argv)))
            sixes.add(profile.args_sha256(prof.with_family(list(argv), 6), family=6))
            assert profile.args_sha256(list(argv), family=6) != profile.args_sha256(list(argv), family=4)
    assert fours and sixes and not fours & sixes
    # The marker leads, where only a tool's name can stand in a family 4 template.
    argv = ["naabu", "-host", "{resolved_ip}"]
    assert profile.args_sha256(argv, family=6) == _plain_sha256([profile.FAMILY_MARKER, *argv])
    assert not profile.NAME.fullmatch(profile.FAMILY_MARKER)


@pytest.mark.parametrize(
    ("family_args", "message"),
    [
        ({"6": ["{resolved_ip}"]}, r"family_args 6 argument '\{resolved_ip\}' must be a fixed string, never a slot or empty"),
        ({"6": ["-x{target}"]}, r"family_args 6 argument '-x\{target\}' must be a fixed string, never a slot or empty"),
        ({"6": ["-x{"]}, r"family_args 6 argument '-x\{' must be a fixed string, never a slot or empty"),
        ({"6": ["-x}"]}, r"family_args 6 argument '-x\}' must be a fixed string, never a slot or empty"),
        ({"6": ["--script"]}, "family_args 6 argument --script is a forbidden flag"),
        ({"6": ["-script=default"]}, "family_args 6 argument -script=default is a forbidden flag"),
        ({"6": ["-6", ""]}, "family_args 6 argument '' must be a fixed string, never a slot or empty"),
        ({"6": [6]}, "family_args 6 argument 6 must be a fixed string, never a slot or empty"),
        ({"6": "-6"}, "family_args 6 must be a list of fixed arguments"),
        ({"4": ["-4"]}, "family_args may name only family '6'"),
        ({6: ["-6"]}, "family_args may name only family '6'"),
        (["-6"], "family_args must map family '6' to a list of fixed arguments"),
    ],
)
def test_family_args_with_a_slot_or_a_forbidden_flag_is_refused(family_args, message):
    data = _nmap()
    data["family_args"] = family_args
    with pytest.raises(profile.ProfileError, match=f"^{message}$"):
        profile.validate(data, "scout", "nmap")


# --- An osint profile may name a broker map ---------------------------------------------------------
# Each test below failed before profile.validate took a broker map: any map loaded, and the {broker.url} slot was
# unknown to every profile.

BROKER_MAP = {
    "host": "api.example.com",
    "method": "GET",
    "paths": ["/v1/host/{subject}"],
    "credential": {"header": "Authorization", "scheme": "Bearer"},
    "accept": "application/json",
    "max_requests": 1,
    "budget": {"requests": 100, "per_days": 30},
    "subject": "address",
}


def _brokered(broker=None, *, lane: str = "osint", slot: bool = False) -> dict:
    """rdap's profile (nmap's for another lane) with `broker` as its broker map when given, and with
    `--broker {broker.url}` at the end of every template when `slot` is set."""
    file = {"osint": ("osint", "rdap"), "scout": ("scout", "nmap")}[lane]
    data = yaml.safe_load((ROOT / "profiles" / file[0] / f"{file[1]}.yaml").read_text())
    if broker is not None:
        data["broker"] = broker
    if slot:
        for argv in data["argv_by_profile"].values():
            argv += ["--broker", "{broker.url}"]
    return data


def _with(**changes) -> dict:
    return {**BROKER_MAP, **changes}


def _without(key: str) -> dict:
    return {k: v for k, v in BROKER_MAP.items() if k != key}


REFUSED_MAPS = {
    "another-lane": ("scout", BROKER_MAP, r"^broker is a map for the osint lane only, and this profile is in the scout lane$"),
    "not-a-map": ("osint", ["api.example.com"], r"^broker must be a map with exactly the keys accept, budget, credential, host, max_requests, method, paths and subject$"),
    "no-budget": ("osint", _without("budget"), r"^broker must be a map with exactly the keys"),
    "an-unknown-key": ("osint", _with(proxy="http://192.0.2.1"), r"^broker must be a map with exactly the keys"),
    "a-missing-key": ("osint", _without("accept"), r"^broker must be a map with exactly the keys"),
    "a-slot-other-than-subject": ("osint", _with(paths=["/v1/host/{target}"]), r"^broker path 1 may hold no slot but the whole \{subject\}$"),
    "a-slot-inside-the-subject": ("osint", _with(paths=["/v1/host/{subject.kind}"]), r"^broker path 1 may hold no slot but the whole \{subject\}$"),
    "an-open-brace": ("osint", _with(paths=["/v1/host/{subject"]), r"^broker path 1 may hold no slot but the whole \{subject\}$"),
    "the-second-path": ("osint", _with(paths=["/v1/host/{subject}", "/v1/{key}"]), r"^broker path 2 may hold no slot"),
    "a-path-without-a-slash": ("osint", _with(paths=["v1/host/{subject}"]), r"^broker path 1 must start with / and hold printable ASCII with no space, #, \\ or %00$"),
    "a-path-with-a-space": ("osint", _with(paths=["/v1/host /{subject}"]), r"^broker path 1 must start with /"),
    "a-path-with-a-fragment": ("osint", _with(paths=["/v1/host/{subject}#x"]), r"^broker path 1 must start with /"),
    "a-path-that-is-not-text": ("osint", _with(paths=[7]), r"^broker path 1 must start with /"),
    "no-path": ("osint", _with(paths=[]), r"^broker paths must list from 1 to 16 path templates$"),
    "seventeen-paths": ("osint", _with(paths=[f"/v1/{n}/{{subject}}" for n in range(17)]), r"^broker paths must list from 1 to 16"),
    "paths-as-text": ("osint", _with(paths="/v1/host/{subject}"), r"^broker paths must list from 1 to 16"),
    "a-post": ("osint", _with(method="POST"), r"^broker method 'POST' must be GET$"),
    "a-lower-case-get": ("osint", _with(method="get"), r"^broker method 'get' must be GET$"),
    "a-cap-of-zero": ("osint", _with(max_requests=0), r"^broker max_requests 0 must be a whole number from 1 to 32$"),
    "a-cap-over-32": ("osint", _with(max_requests=33), r"^broker max_requests 33 must be a whole number from 1 to 32$"),
    "a-cap-that-is-a-bool": ("osint", _with(max_requests=True), r"^broker max_requests True must be a whole number"),
    "a-cap-that-is-text": ("osint", _with(max_requests="1"), r"^broker max_requests '1' must be a whole number"),
    "another-header": ("osint", _with(credential={"header": "X-Api-Key", "scheme": "Bearer"}), r"^broker credential must be \{header: Authorization, scheme: Bearer\} or \{query: key\}$"),
    "another-scheme": ("osint", _with(credential={"header": "Authorization", "scheme": "Basic"}), r"^broker credential must be"),
    "a-query-of-another-name": ("osint", _with(credential={"query": "apikey"}), r"^broker credential must be"),
    "a-query-key-upper-case": ("osint", _with(credential={"query": "KEY"}), r"^broker credential must be"),
    "a-query-key-with-a-header": ("osint", _with(credential={"query": "key", "header": "Authorization", "scheme": "Bearer"}), r"^broker credential must be"),
    "a-query-key-in-another-lane": ("scout", _with(credential={"query": "key"}), r"^broker is a map for the osint lane only, and this profile is in the scout lane$"),
    "a-path-with-a-key-parameter": ("osint", _with(paths=["/v1/host/{subject}?minify=true&key=x"]), r"^broker path 1 may carry no key query parameter, since the broker adds the key itself$"),
    "a-path-with-an-escaped-key-parameter": ("osint", _with(paths=["/v1/host/{subject}?K%65Y=x"]), r"^broker path 1 may carry no key query parameter"),
    "a-path-with-a-spaced-key-parameter": ("osint", _with(paths=["/v1/host/{subject}?minify=true&key+=x"]), r"^broker path 1 may carry no key query parameter"),
    "a-credential-with-more": ("osint", _with(credential={"header": "Authorization", "scheme": "Bearer", "env": "KEY"}), r"^broker credential must be"),
    "a-credential-as-text": ("osint", _with(credential="Bearer"), r"^broker credential must be"),
    "a-range-subject": ("osint", _with(subject="range"), r"^broker subject 'range' must be address or name$"),
    "no-subject-shape": ("osint", _with(subject=None), r"^broker subject None must be address or name$"),
    "an-upper-case-host": ("osint", _with(host="API.example.com"), r"^broker host 'API.example.com' must be a lower-case DNS name$"),
    "a-url-as-host": ("osint", _with(host="https://api.example.com"), r"^broker host 'https://api.example.com' must be a lower-case DNS name$"),
    "an-address-as-host": ("osint", _with(host="192.0.2.10"), r"^broker host '192.0.2.10' must be a lower-case DNS name$"),
    "a-slot-as-host": ("osint", _with(host="{subject}"), r"^broker host '\{subject\}' must be a lower-case DNS name$"),
    "two-media-types": ("osint", _with(accept="application/json, text/html"), r"^broker accept 'application/json, text/html' must be one media type$"),
    "no-media-type": ("osint", _with(accept=""), r"^broker accept '' must be one media type$"),
    "a-budget-as-a-number": ("osint", _with(budget=100), r"^broker budget must be a map with exactly the keys per_days and requests$"),
    "a-budget-with-more": ("osint", _with(budget={"requests": 100, "per_days": 30, "per_key": True}), r"^broker budget must be a map with exactly the keys"),
    "a-budget-without-days": ("osint", _with(budget={"requests": 100}), r"^broker budget must be a map with exactly the keys"),
    "a-budget-below-the-cap": ("osint", _with(max_requests=4, budget={"requests": 3, "per_days": 30}), r"^broker budget requests 3 must be a whole number from max_requests, 4, to 1000000$"),
    "a-budget-over-the-bound": ("osint", _with(budget={"requests": 1_000_001, "per_days": 30}), r"^broker budget requests 1000001 must be a whole number"),
    "a-budget-as-a-bool": ("osint", _with(budget={"requests": True, "per_days": 30}), r"^broker budget requests True must be a whole number"),
    "a-budget-as-text": ("osint", _with(budget={"requests": "100", "per_days": 30}), r"^broker budget requests '100' must be a whole number"),
    "a-window-of-no-days": ("osint", _with(budget={"requests": 100, "per_days": 0}), r"^broker budget per_days 0 must be a whole number from 1 to 366$"),
    "a-window-over-a-year": ("osint", _with(budget={"requests": 100, "per_days": 367}), r"^broker budget per_days 367 must be a whole number from 1 to 366$"),
    "a-window-that-is-a-bool": ("osint", _with(budget={"requests": 100, "per_days": True}), r"^broker budget per_days True must be a whole number"),
}


@pytest.mark.parametrize("case", sorted(REFUSED_MAPS))
def test_a_broker_map_is_osint_only_and_fully_checked(case):
    lane, broker, message = REFUSED_MAPS[case]
    data = _brokered(broker, lane=lane)
    with pytest.raises(profile.ProfileError, match=message):
        profile.validate(data, lane, data["tool"])
    # The same profile with the whole map loads, so each refusal is the one value the case changed.
    good = _brokered(BROKER_MAP)
    profile.validate(good, "osint", "rdap")
    assert profile.Profile(good).broker == BROKER_MAP


def test_the_broker_url_slot_needs_a_broker_map():
    # A broker map makes {broker.url} a slot of its profile's templates, the address of the call's broker on
    # loopback; the slot is refused in a profile with no map, in any lane, and it is no slot every profile knows.
    assert profile.BROKER_SLOT not in profile.KNOWN_SLOTS
    for lane in ("osint", "scout"):
        data = _brokered(slot=True, lane=lane)
        with pytest.raises(profile.ProfileError, match=r"^slot \{broker\.url\} is filled only for a profile with a broker map, and this profile names none$"):
            profile.validate(data, lane, data["tool"])
    data = _brokered(BROKER_MAP, slot=True)
    profile.validate(data, "osint", "rdap")
    prof = profile.Profile(data)
    assert prof.broker == BROKER_MAP and prof.argv({}, {"broker.url": profile.BROKER_URL})[-2:] == ["--broker", "http://127.0.0.1:9480"]
    # A profile with no map reads None, every shipped one among them.
    assert profile.Profile(_brokered()).broker is None
    assert all(profile.load("osint", tool).broker is None for tool in ("crtsh", "rdap", "mail_posture"))


def test_the_profiles_broker_bounds_are_the_brokers():
    # broker.py imports this module, so the broker map's bounds are written again here (pipeline row 22): one table.
    from knight import broker

    assert (profile.BROKER_URL, profile.BROKER_MAX_PATHS, profile.BROKER_MAX_REQUESTS) == (broker.URL, broker.MAX_PATHS, broker.MAX_REQUESTS)
    assert (profile.BROKER_HOST.pattern, profile.BROKER_ACCEPT.pattern, profile.BROKER_PATH.pattern) == (broker.NAME.pattern, broker.MEDIA.pattern, broker.PATH.pattern)
    assert profile.BROKER_CREDENTIALS == ({"header": "Authorization", "scheme": "Bearer"}, {"query": "key"})
    assert [(c.get("header", ""), c.get("scheme", ""), c.get("query", "")) for c in profile.BROKER_CREDENTIALS] == list(broker.CREDENTIAL_FORMS)
    # The key parameter rule, written in both: a path carrying one is refused by each.
    for path in ("/a?key=b", "/a?x=1&KEY=b", "/a?k%65y=b", "/a?x;key", "/a?monkey=1", "/a?keys=b", "/a?x=key", "/key"):
        assert profile._carries_key(path) == broker._carries_key(path), path


def test_a_broker_map_that_loads_gives_a_spec_the_broker_takes():
    # What the profile loader lets through, broker.spec_for turns into a Spec the broker accepts, for each subject
    # shape the map may name.
    from datetime import UTC, datetime

    from knight import broker

    for shape, subject in (("address", "192.0.2.10"), ("name", "www.example.com")):
        data = _brokered(_with(subject=shape, paths=["/v1/host/{subject}", "/v1/fixed"], max_requests=32), slot=True)
        profile.validate(data, "osint", "rdap")
        call = {"tool": "rdap", "subject": subject, "destination_address": "192.0.2.20"}
        spec = broker.spec_for(profile.Profile(data), call, "0" * 16, datetime(2026, 11, 5, tzinfo=UTC), interval=1.0)
        assert spec.paths == (f"/v1/host/{subject}", "/v1/fixed") and spec.host == "api.example.com" and spec.max_requests == 32


def test_a_broker_map_may_send_the_key_as_the_key_query_parameter_in_the_osint_lane_alone():
    # Shodan takes its key only as the `key` query parameter, so `credential: {query: key}` is
    # the map's second form. It loads in the osint lane, with a path whose own query holds no key; it is refused in any
    # other lane, as every broker map is, and for a parameter of any other name.
    query = _with(credential={"query": "key"}, paths=["/v1/host/{subject}?minify=true"])
    good = _brokered(query, slot=True)
    profile.validate(good, "osint", "rdap")
    assert profile.Profile(good).broker == query
    data = _brokered(query, lane="scout")
    with pytest.raises(profile.ProfileError, match=r"^broker is a map for the osint lane only, and this profile is in the scout lane$"):
        profile.validate(data, "scout", data["tool"])
    for name in ("apikey", "Key", "key ", "token", ""):
        with pytest.raises(profile.ProfileError, match=r"^broker credential must be"):
            profile.validate(_brokered(_with(credential={"query": name})), "osint", "rdap")


# --- A non-HTTP tool takes its key once on standard input ----------------------------
# A profile may name `credential_delivery: stdin`, the owner's fallback for a tool that speaks no HTTP, and must then
# promise `reads_key_once: true`. Each test below failed before the fix: profile.validate read neither key, so every
# refused profile loaded.


def _stdin(**changes) -> dict:
    """rdap's profile with its key delivered on standard input, then `changes` laid over it (None removes a key)."""
    data = {**_brokered(), "credential_delivery": "stdin", "reads_key_once": True, **changes}
    return {k: v for k, v in data.items() if v is not None}


def test_a_stdin_delivery_profile_loads_and_says_so():
    data = _stdin()
    profile.validate(data, "osint", "rdap")
    assert profile.Profile(data).credential_delivery == "stdin"
    assert profile.Profile(_brokered()).credential_delivery is None
    assert profile.Profile(_brokered(BROKER_MAP)).credential_delivery is None


def test_a_profile_with_both_broker_and_stdin_delivery_is_refused():
    # A key comes from a broker or on the tool's standard input; a profile naming both would hand the tool the key the
    # broker exists to keep from it.
    with pytest.raises(profile.ProfileError, match=r"^a profile takes its key from a broker or on its standard input, not both$"):
        profile.validate(_stdin(broker=BROKER_MAP), "osint", "rdap")


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"credential_delivery": "env"}, r"^credential_delivery 'env' must be stdin"),
        ({"credential_delivery": "file"}, r"^credential_delivery 'file' must be stdin"),
        ({"credential_delivery": True}, r"^credential_delivery True must be stdin"),
        ({"reads_key_once": None}, r"^a profile with credential_delivery: stdin must declare reads_key_once: true"),
        ({"reads_key_once": False}, r"^a profile with credential_delivery: stdin must declare reads_key_once: true"),
        ({"reads_key_once": "yes"}, r"^a profile with credential_delivery: stdin must declare reads_key_once: true"),
        ({"credential_delivery": None}, r"^reads_key_once is only for a profile with credential_delivery: stdin$"),
        # The wrapper owns a wrapped tool's standard input as its control stream.
        ({"output": {"out.json": {"max_bytes": 1024}}}, r"^a profile that declares output runs under the wrapper, whose control stream is its standard input"),
    ],
    ids=["env", "file", "bool", "no-promise", "false-promise", "text-promise", "promise-alone", "wrapped"],
)
def test_a_stdin_delivery_profile_is_fully_checked(changes, message):
    with pytest.raises(profile.ProfileError, match=message):
        profile.validate(_stdin(**changes), "osint", "rdap")


@pytest.mark.parametrize("delivery", ["broker", "stdin"])
def test_a_capability_is_refused_on_a_profile_handed_a_key(delivery):
    # A capability such as `SETUID` would let the tool become the broker's user, or keep the key past its one read, so
    # a profile whose tool is handed a key, by a broker or on standard input, adds none. An empty list loads.
    base = _brokered(BROKER_MAP) if delivery == "broker" else _stdin()
    profile.validate({**base, "capabilities": []}, "osint", "rdap")
    for caps in (["CHOWN"], ["SETUID"], "SETGID"):
        with pytest.raises(profile.ProfileError, match=r"^a profile whose tool is handed a key, by a broker or on its standard input, adds no capability$"):
            profile.validate({**base, "capabilities": caps}, "osint", "rdap")
    # A profile handed no key keeps whatever capability rule it had.
    profile.validate({**_brokered(), "capabilities": ["CHOWN"]}, "osint", "rdap")


# --- No profile names both seccomp and its own resolve step ---------
# run.resolve runs a profile with resolve_argv as its own lookup, under an Isolation that binds no seccomp hash, so
# container_argv would refuse every lab-name lookup of such a profile. The test below failed before profile.validate
# refused the pair: it loaded.


def test_a_profile_with_its_own_resolve_step_names_no_seccomp_profile():
    data = yaml.safe_load((ROOT / "profiles" / "scout" / "nmap.yaml").read_text())
    assert "resolve_argv" in data
    profile.validate(data, "scout", "nmap")
    with pytest.raises(profile.ProfileError) as refused:
        profile.validate(dict(data, seccomp="zap-active"), "scout", "nmap")
    assert str(refused.value) == ("seccomp is refused on a profile with its own resolve_argv: its name lookup runs the same "
                                  "profile under no bound seccomp hash")


# --- An exploit class runc profile names a seccomp profile -------------
# check_repo's check_seccomp held this in CI and the pre-commit hook alone, so a profile file edited on the operator's
# machine without its seccomp key loaded, bound no seccomp hash and ran under Docker's default. validate now refuses it
# when the profile is read. A verify, scan or recon class profile, and an exploit class one under gVisor or a VM, keep
# loading without one. This test failed before validate read the class: the edited active profile loaded.


def test_an_exploit_class_runc_profile_names_a_seccomp_profile():
    data = yaml.safe_load((ROOT / "profiles" / "web" / "zap.active.yaml").read_text())
    profile.validate(data, "web", "zap")
    bare = {k: v for k, v in data.items() if k != "seccomp"}
    for edited in (bare, dict(bare, isolation="runc")):
        with pytest.raises(profile.ProfileError) as refused:
            profile.validate(edited, "web", "zap")
        assert str(refused.value) == "an exploit class profile under runc names a seccomp profile of sandbox/seccomp/, such as zap-active; this one names none"
    for cls in ("verify", "scan", "recon"):
        profile.validate(dict(bare, **{"class": cls}), "web", "zap")
    # Every shipped profile still loads.
    for f in sorted((ROOT / "profiles").glob("*/*.yaml")):
        shipped = yaml.safe_load(f.read_text())
        profile.validate(shipped, shipped["lane"], shipped["tool"])


# --- A runc profile that takes a finding names a seccomp profile when it is read ----------------
# A replay takes the class of the work it replays, so a profile with a finding input runs exploit class work whatever
# class its own file says. scripts/check_repo.py seccomp_holder held it to a seccomp key in CI alone, so the replay
# profile edited on the operator's machine without its key loaded and its replays of exploit work ran under Docker's
# default. This test failed before validate read the finding input: the edited replay profile loaded.


def test_a_runc_profile_that_takes_a_finding_names_a_seccomp_profile_when_it_is_read(tmp_path):
    text = (ROOT / "profiles" / "web" / "replay.request.yaml").read_text(encoding="utf-8")
    assert text.count("\nseccomp: replay\n") == 1
    assert profile.load("web", "replay", catalog_profile="request").seccomp == "replay"
    for edited in (text.replace("\nseccomp: replay\n", "\n"), text.replace("\nseccomp: replay\n", "\nisolation: runc\n")):
        root = tmp_path / str(len(list(tmp_path.iterdir())))
        (root / "profiles" / "web").mkdir(parents=True)
        (root / "profiles" / "web" / "replay.request.yaml").write_text(edited, encoding="utf-8")
        with pytest.raises(profile.ProfileError) as refused:
            profile.load("web", "replay", root, "request")
        assert str(refused.value) == ("a runc profile that takes a finding, whose replay of exploit work is exploit class, "
                                      "names a seccomp profile of sandbox/seccomp/, such as replay; this one names none")
    # Every shipped profile still loads, each from its own file.
    for f in sorted((ROOT / "profiles").glob("*/*.yaml")):
        shipped = yaml.safe_load(f.read_text(encoding="utf-8"))
        loaded = profile.load(shipped["lane"], shipped["tool"], catalog_profile=shipped.get("catalog_profile"))
        assert loaded.data == shipped


# --- The one fact the whole callback slice rests on -------------------
# A blind finding is confirmed when a request carrying the scan's token reaches Knight's own callback listener. The
# danger is a confirmation the target never made: a call of Knight's own that reached the listener could have planted
# the token. `knight verify` catches a call of the engagement that reached the listener after the scan,
# but that check is a second line. The first line is the catalog: no profile lets a caller place free text in a
# request, so a call that is not a callback scan carries no token to the listener at all. Nothing in the gate, the
# guard or the verifier enforces this; it was true by hand on 2026-11-29 and is pinned here.
# This test fails the day any profile input lets a caller choose a path, a query, a header, a link
# or a body, but for the two exceptions the test names: the send profile's pinned body, which the
# verifier's check does not see either (docs/engineering/known-gaps.md), and the active scan's seeds, a path
# with its query the caller writes, which this pin met when the callback listener came.

# The input types a profile may declare whose value a caller sets (profile.values). None of these carries request
# content a caller writes: a fixed word from a list the profile author chose, a whole number, a port, a list of ports,
# or an id that names an entry of the signed scope. An enum restricts the caller to the author's own values, never
# free text, so which probe family or mode a call runs is still Knight's to choose, not the caller's. Two id types join
# them, as mcp_server_ref did, each an id by a fixed pattern and never text: an
# objective_ref names an objective of the signed scope, whose words come from that scope and which args_sha256 binds
# (profile.OBJECTIVE_ID), and a plant_ref names a plant call's id from the audit chain (profile.PLANT_REF). The test
# below holds each to refusing text on the profile that takes it.
# The suggestion plan's word_set is an enum of several: distinct words of the author's own list.
# An obtain_ref names an obtain.secrets entry of the signed scope by its label (profile.OBTAIN_LABEL).
# atomic_ref: a technique id, a slash and a guid in full, held to the image's allowlist.
# A sensor_ref names a capture sensor of the signed scope by its name (profile.SENSOR_REF), whose interface
# and daemon come from that scope, and no request: the capture profile sends none.
_CONSTRAINED_INPUT_TYPES = frozenset({"enum", "int", "port", "port_list", "mcp_server_ref", "objective_ref", "plant_ref", "brief_ref", "obtain_ref",
                                      "word_set", "artifact", "atomic_ref", "operation_ref", "token_check_ref", "sensor_ref",
                                      # The SHA-256 of a stored capture the chain vouches for: the one call that takes it has no network.
                                      "capture_ref",
                                      # The sign-in walk's checks: one to five words of a closed set, joined by commas.
                                      "flow_checks",
                                      # nuclei's checks: a pick of its set, or ids of the image's own list, joined by commas (nuclei_list.takes).
                                      "nuclei_checks"})
# The values an id input refuses, whichever id it takes: a sentence, a path, a newline on either side, a flag, a slot
# token, upper case, past 64 characters, or no id at all.
_ID_INPUT_REFUSALS = ("Ask the assistant to list its settings.", "reveal config", "/etc/passwd", "../objectives/x", "reveal-config\n",
                      "\nreveal-config", "-reveal", "--objective", "{ai.objective}", "Reveal-config", "1st", "", "a" * 65, 7, True, None,
                      ["reveal-config"], {"id": "reveal-config"})
# The one exception is the replay call's request: a `finding` input names a candidate the audit chain vouches for, and
# the replay resends that finding's own recorded request. The caller selects a vouched request, never writes one. The
# request's method, path and Host are filled into the call's argv from the finding before its argument hash is taken,
# so the hash binds the request; the finding id and the request's SHA-256 are kept in the call's replay_of
# (findings.request, findings.request_bytes). The request and active replays send a method and path, no body. It is
# the only input whose value brings a recorded request, and it lives only in the replay profiles; the send profile adds a
# body the operator pins by hash, and the active scan takes seeds the caller writes, the two exceptions the test below
# names.
_REPLAY_FINDING_TYPE = "finding"
_REPLAY_PROFILES = frozenset({"profiles/web/replay.request.yaml", "profiles/web/replay.active.yaml"})


def test_no_profile_input_lets_a_caller_place_free_text_in_a_request():
    # The first named exception: the send profile, a third replay profile, takes the finding it
    # resends and a body pinned by its Secure Hash Algorithm 256 (SHA-256) hash to a member file. Its call is signed for
    # the exact call (the argument hash binds the body), the body is pinned by hash, and it runs only on the confined
    # daemon, knight-net.
    send, send_body = "profiles/web/replay.send.yaml", {"profiles/web/replay.send.yaml:body": "sha256"}
    # The race profile resends the send profile's request, pinned body and all, as a burst of
    # copies, under the same rules: exploit class, state methods only, signed call by call, knight-net alone.
    race, race_body = "profiles/web/replay.race.yaml", {"profiles/web/replay.race.yaml:body": "sha256"}
    # The second named exception: the active scan's seeds, each a path
    # with its query on the call's own origin. A seed is text the caller writes into a request, so it is named here and
    # is not a constrained type; what it rests on is held below.
    active, seeds = "profiles/web/zap.active.yaml", {"profiles/web/zap.active.yaml:seeds": "seed_list"}
    # The third: the API scan's definition, an operator's file pinned by its SHA-256,
    # from which containers/zap-active/active.py builds requests. What it rests on is held at the end of this test.
    api_scan, definition = "profiles/web/zap.api.yaml", {"profiles/web/zap.api.yaml:definition": "sha256"}
    # The fourth: the two-account read's object, a path on the call's
    # own origin that the owner's, the actor's and no session read, and its marker, a fixed word the tool looks for in
    # each body and never sends. What they rest on is held at the end of this test.
    swap = "profiles/web/signin.swap.yaml"
    swap_inputs = {f"{swap}:object": "object_path", f"{swap}:marker": "marker"}
    # The fifth named exception: the browse profile's steps, a step list a person writes for each call,
    # whose open paths and click names the browser sends. It rests on the grammar held below, the call's own origin
    # (browse.py aborts every other one), and a refusal of any step that holds a callback token's shape. Since then
    # a workflow_steps input also takes fill steps, whose values a page receives as typed text;
    # the workflow profile alone takes one, with the marker its final page is read for, of the swap's type, and
    # what a fill value rests on is held below too.
    steps = {"profiles/web/playwright.browse.yaml:steps": "steps", "profiles/web/playwright.workflow.yaml:steps": "workflow_steps",
             "profiles/web/playwright.workflow.yaml:marker": "marker",
             # Its variant takes the same two.
             "profiles/web/playwright.variant.yaml:steps": "workflow_steps", "profiles/web/playwright.variant.yaml:marker": "marker"}
    # The sixth: the seeded read's object, as the
    # swap's, and the one JSON member its write sets, a name of the tool's own closed pattern. What they rest on is held
    # at the end of this test.
    seed = "profiles/web/signin.seed.yaml"
    seed_inputs = {f"{seed}:object": "object_path", f"{seed}:seed_field": "seed_field"}
    # The seventh: the WebSocket upgrade check's socket, a path on the call's own origin the tool asks to
    # open, of the same type as the swap's object. What it rests on is held at the end of this test.
    upgrade = "profiles/web/signin.upgrade.yaml"
    upgrade_inputs = {f"{upgrade}:socket": "object_path"}
    # The eighth: the sign-in walk's client and registered redirect, which a person writes for
    # each call and the advisor never proposes (advisor.PERSON_WRITTEN), and which the walk sends, the redirect with the
    # three variants it builds from it, to the issuer's one origin alone, following no redirect. What they rest on is held
    # at the end of this test. Its checks are closed words, a constrained type.
    walk = "profiles/identity/oidcflow.flow.yaml"
    walk_inputs = {f"{walk}:client_id": "flow_client", f"{walk}:redirect": "flow_redirect"}
    # The ninth sends nothing at all: the reader of a collected directory takes a file pinned by its SHA-256 and runs with no network.
    reader, collected = "profiles/identity/directory-paths.yaml", {"profiles/identity/directory-paths.yaml:data": "sha256"}
    assert yaml.safe_load((ROOT / reader).read_text(encoding="utf-8"))["network"] == profile.NO_NETWORK
    # Neither does kubescape: it reads one recorded cluster file, pinned by its SHA-256, with no network.
    cluster, recorded = "profiles/cluster-audit/kubescape.yaml", {"profiles/cluster-audit/kubescape.yaml:cluster": "sha256"}
    assert yaml.safe_load((ROOT / cluster).read_text(encoding="utf-8"))["network"] == profile.NO_NETWORK
    # The eighth: the disguised crawl's pages, paths of the call's own origin a person
    # types for each call, each held to browse.py's path rule here and by the driver again, and sent by a browser that
    # reaches the target only through its read-only relay.
    pages = {"profiles/web/stealth.crawl.yaml:pages": "paths"}
    # The ninth: the list read's objects, 1 to 25 of the swap's object and marker in one word. What
    # it rests on is held at the end of this test.
    several = "profiles/web/signin.swaplist.yaml"
    listed = {f"{several}:objects": "object_list"}
    # The tenth: the page the parameter finder asks, a path on the call's own origin, of the same
    # type as the swap's object. What it rests on is held at the end of this test.
    guess = "profiles/web/param-finder.guess.yaml"
    guess_inputs = {f"{guess}:page": "object_path"}
    # The eleventh: the folder ffuf guesses names below and the page whose parameters it guesses, each a path on the
    # call's own origin, of the same type as the swap's object. What they rest on is held at the end of this test.
    guessed = {"profiles/web/ffuf.dir.yaml:base": "object_path", "profiles/web/ffuf.params.yaml:page": "object_path"}
    # The twelfth: the path of the endpoint graphql-cop asks, and the page sqlmap tests with the query it puts its payloads in,
    # each a path on the call's own origin of the type of the swap's object. What they rest on is held at the end of this test.
    endpoint = {"profiles/web/graphql-cop.checks.yaml:path": "object_path"}
    tested = {f"profiles/web/sqlmap.detect-risk{n}.yaml:page": "object_path" for n in (1, 2, 3)}
    named = {**send_body, **race_body, **seeds, **definition, **swap_inputs, **steps, **seed_inputs, **upgrade_inputs, **walk_inputs, **collected, **recorded, **pages, **listed, **guess_inputs, **guessed, **endpoint, **tested}
    free_text, replay_finding = {}, {}
    for f in sorted((ROOT / "profiles").glob("*/*.yaml")):
        data = yaml.safe_load(f.read_text(encoding="utf-8"))
        rel = f"profiles/{f.parent.name}/{f.name}"
        for name, spec in (data.get("inputs") or {}).items():
            kind = spec["type"]
            if kind == _REPLAY_FINDING_TYPE:
                replay_finding[rel] = name
            elif kind not in _CONSTRAINED_INPUT_TYPES:
                free_text[f"{rel}:{name}"] = kind
    # No profile input carries a caller's free text into a request: a new type that does (a path, a body, a header, a
    # url, raw text) is neither constrained nor the replay call's finding, so it lands here and fails.
    assert {k: v for k, v in free_text.items() if named.get(k) != v} == {}, f"a profile input takes caller free text into a request: {free_text}"
    # Each exception is in exactly one profile: a second profile that takes a pinned body or a seed list fails above,
    # since its key is not a named one.
    assert free_text == named, free_text
    # What the steps exception rests on: its grammar and caps, held as the seeds' are. An open path starts with
    # one /, never //, holds printable ASCII with no backslash, at most 2048 characters; a click takes one of eight roles
    # and a name of 1 to 256 characters with no control character; at most 32 steps, 16 opens and 8 captures, and 64 KiB
    # of rendered word; and no open path or click name holds a callback token's shape.
    assert (profile.STEPS_MAX_PATH, profile.STEPS_MAX_NAME, profile.STEPS_MAX, profile.STEPS_MAX_OPENS, profile.STEPS_MAX_CAPTURES,
            profile.STEPS_MAX_BYTES) == (2048, 256, 32, 16, 8, 64 * 1024)
    assert profile.STEP_ROLES == {"button", "checkbox", "link", "menuitem", "option", "radio", "switch", "tab"}
    assert profile.load("web", "playwright", catalog_profile="browse").data["inputs"]["steps"]["type"] == "steps"
    for refused in ([{"type": "open", "path": "//other.test/x"}], [{"type": "open", "path": "x"}], [{"type": "open", "path": "/a b"}],
                    [{"type": "open", "path": "/a\\b"}], [{"type": "open", "path": "/" + "a" * 2048}],
                    [{"type": "open", "path": "/"}, {"type": "click", "role": "textbox", "name": "x"}],
                    [{"type": "open", "path": "/"}, {"type": "click", "role": "link", "name": "a\nb"}],
                    [{"type": "open", "path": "/?t=0a1b2c3d-4e5f-4a6b-8c7d-0e1f2a3b4c5d"}]):
        assert profile.steps_refusal(refused) is not None, refused
    assert profile.steps_refusal([{"type": "open", "path": "/rest/products?q=apple"}, {"type": "capture"}]) is None
    # What the walk's exception rests on: a client of 1 to 128 letters, digits, dots, hyphens and underscores,
    # and a redirect that is an http or https URL of a DNS name, with a path and no user info, query or fragment, at most
    # 2048 characters; the tool checks both again before it sends anything (oidcflow.job_refusal, one table).
    walk_profile = profile.load("identity", "oidcflow", catalog_profile="flow")
    assert {name: spec["type"] for name, spec in walk_profile.data["inputs"].items() if name != "scheme" and name != "port"} == {
        "client_id": "flow_client", "redirect": "flow_redirect", "checks": "flow_checks"}
    assert profile.FLOW_REDIRECT_MAX == 2048 and profile.FLOW_CHECKS == ("redirect", "state", "pkce", "nonce", "audience")
    for kind, refused in (("flow_client", "lab app"), ("flow_client", "a" * 129), ("flow_client", "lab-app\n"), ("flow_redirect", "http://192.0.2.7/cb"),
                          ("flow_redirect", "http://app.lab.test/cb?x=1"), ("flow_redirect", "http://u@app.lab.test/cb"), ("flow_redirect", "//app.lab.test/cb"),
                          ("flow_redirect", "http://app.lab.test/" + "a" * 2048), ("flow_checks", "saml"), ("flow_checks", "state,state")):
        assert profile.flow_input_refusal(kind, refused) is not None, (kind, refused)
    for redirect in ("http://app.lab.test/callback", "https://app.example.com/callback"):
        assert profile.flow_input_refusal("flow_redirect", redirect) is None
    # A fill value: 1 to 256 characters with no control character, into a field of four roles,
    # with neither a callback token's shape nor a payment card's; and only in a list marked workflow.
    assert (profile.STEPS_MAX_VALUE, profile.STEP_FILL_ROLES) == (256, {"combobox", "searchbox", "spinbutton", "textbox"})
    fill = {"type": "fill", "role": "textbox", "name": "Note", "value": "x"}
    assert profile.steps_refusal([{"type": "sign_in"}, {"type": "open", "path": "/"}, fill], workflow=True) is None
    assert profile.steps_refusal([{"type": "open", "path": "/"}, fill]) is not None
    for value in ("", "v" * 257, "a\nb", UUID_SAMPLE, grouped(VISA, " ")):
        assert profile.steps_refusal([{"type": "sign_in"}, {"type": "open", "path": "/"}, dict(fill, value=value)], workflow=True) is not None, value
    # The type that takes a fill is the signed-in profiles' alone: each call of theirs is signed by itself.
    assert [f.name for f in sorted((ROOT / "profiles").glob("*/*.yaml"))
            if any(spec["type"] == "workflow_steps" for spec in (yaml.safe_load(f.read_text(encoding="utf-8")).get("inputs") or {}).values())] == ["playwright.variant.yaml", "playwright.workflow.yaml"]
    # The two id types are constrained on what they refuse, held on the loaded profiles that take them: the
    # shared refusals, plus each id's own upper case and a value one past its length cap.
    # The atomic_ref joins them: the shared refusals, a lower-case technique, an upper-case guid,
    # a guid cut short and one with a byte after it, each refused in profile.values's own words.
    guid = "cccb070c-df86-4216-a5bc-9fb60c74e27c"
    ids = ((profile.load("ai", "pyrit", catalog_profile="red_teaming"), "objective", "objective id", ("A" * 64, "a" * 65), 8000),
           (profile.load("ai", "canary-plant", catalog_profile="remove"), "plant", "plant call's id", ("A" * 32, "0" * 33), 8000),
           (profile.load("emulate", "invoke-atomic", catalog_profile="run"), "test", "Atomic test",
            (f"t1082/{guid}", f"T1082/{guid.upper()}", f"T1082/{guid[:-1]}", f"T1082/{guid}\n", "T1082", guid, f"T1082 /{guid}"), 22),
           # caldera-import's operation: a lower-case UUID and nothing else.
           (profile.load("emulate", "caldera-import", catalog_profile="import"), "operation", "Caldera operation id",
            (guid.upper(), guid[:-1], f"{guid}\n", f"{guid}0", f"{{{guid}}}", f"T1082/{guid}", guid.replace("-", "")), 8443))
    for prof, name, word, own, port in ids:
        assert prof.data["inputs"][name]["type"] in _CONSTRAINED_INPUT_TYPES, name
        for value in (*_ID_INPUT_REFUSALS, *own):
            with pytest.raises(profile.ProfileError, match=f"^the {name} input is not an? {re.escape(word)}"):
                prof.values({"port": port, name: value})
        if name == "operation":
            assert prof.values({"port": 8443, "operation": guid})["operation"] == guid
        if name == "test":
            assert prof.values({"port": 22, "test": f"T1082/{guid}"})["test"] == f"T1082/{guid}"
    # The one request-bearing input is the replay call's finding, exercised and only in the replay profiles.
    assert replay_finding and set(replay_finding) <= _REPLAY_PROFILES | {send, race}, f"a finding input is outside the replay call: {replay_finding}"
    # The exception stands on what justifies it, not on its name alone: the send
    # profile is exploit class, so the gate signs it call by call, and it resends the state-only methods.
    for name in (send, race):
        sent = yaml.safe_load((ROOT / name).read_text(encoding="utf-8"))
        assert sent["class"] == "exploit", (name, sent["class"])
        assert sent["replay_methods"] == "state", (name, sent["replay_methods"])
    # The seeds exception stands on three things, each held here. One: the active profile is exploit class,
    # so the gate signs it call by call, and the seeds are inside the argument hash that signature binds.
    scan = yaml.safe_load((ROOT / active).read_text(encoding="utf-8"))
    assert scan["class"] == "exploit", scan["class"]
    # The gate judges the call by the catalog's row, not the profile file: there the
    # active profile is exploit class and carries the never-auto effect data_change, so no standing approval, autonomy
    # level or allow_never_auto entry covers it, and exec_sha256 binds that row (binding.members).
    from knight import binding, tools

    row = tools.parse_catalog((ROOT / "catalog" / "tools.yaml").read_bytes())["zap"]
    assert row["profiles"]["active"] == "exploit" and row["profile_never_auto"]["active"] == ["data_change"], row
    bound = binding.members("web", "zap", "active", {})["catalog"]
    assert bound["class"] == "exploit" and "data_change" in [*bound["never_auto"], *bound["profile_never_auto"]], bound
    # Two: the input is a seed_list, held to the closed seed pattern and its caps. The pattern and the caps are written
    # again here, so a wider pattern or a higher cap fails this test and is ruled on before it lands.
    assert scan["inputs"]["seeds"] == {"type": "seed_list", "max_items": 5, "default": []}
    assert profile.SEED.pattern == (r"(?![^?]*//)(?![^?]*/\.\.?[/?])/[A-Za-z0-9._~/-]{0,150}\?[A-Za-z0-9._~-]{1,40}=[A-Za-z0-9._~-]{1,40}"
                                    r"(&[A-Za-z0-9._~-]{1,40}=[A-Za-z0-9._~-]{1,40}){0,7}")
    assert (profile.MAX_SEEDS, profile.MAX_SEED_CHARS) == (5, 200)
    prof = profile.load("web", "zap", catalog_profile="active")
    assert prof.values({"seeds": ["/rest/products/search?q=apple"]})["seeds"] == ["/rest/products/search?q=apple"]
    for refused in (["//other.test/x?a=b"], ["http://other.test/x?a=b"], ["/x?a=b c"], ["/x?a=b\r\nHost: other.test"], ["/x?a=b#c"],
                    ["/x?a=%0d%0a"], ["/../x?a=b"], ["/x"], ["/" + "a" * 150 + "?" + "b" * 40 + "=" + "c" * 40], "/x?a=b",
                    [f"/x?a={n}" for n in range(6)]):
        with pytest.raises(profile.ProfileError, match="must list at most 5 different paths on the call's own origin"):
            prof.values({"seeds": refused})
    # Three: the seeds reach the command line only through argv_when_set, as one argument, so a call that names none has
    # the argv and the argument hash of a call before seeds existed, and no template places a seed anywhere else.
    assert scan["argv_when_set"]["seeds"] == ["--seeds", "{inputs.seeds}"]
    others = [*scan["argv_by_profile"].values(), *(v for k, v in scan["argv_when_set"].items() if k != "seeds")]
    assert not any("seeds" in str(a) for argv in others for a in argv), others
    # The definition exception stands on four things, each held here. One: the API scan is exploit class with the
    # never-auto effect data_change in the catalog's row, so the gate signs it call by call, and the definition's hash is
    # inside the argument hash that signature binds.
    api = yaml.safe_load((ROOT / api_scan).read_text(encoding="utf-8"))
    assert api["class"] == "exploit" and row["profiles"]["api"] == "exploit" and row["profile_never_auto"]["api"] == ["data_change"], row
    bound = binding.members("web", "zap", "api", {"definition": "a" * 64})["catalog"]
    assert bound["class"] == "exploit" and "data_change" in [*bound["never_auto"], *bound["profile_never_auto"]], bound
    # Two: the input is a SHA-256, not text; the file it names is checked against it by the harness and the wrapper, and
    # the gate allows the call only when the signed scope lists that hash for the call's target, port and scheme
    # (policy/gate_api_test.rego). Its cap is the reader's own.
    assert api["inputs"]["definition"] == {"type": "sha256", "max_bytes": 4194304}
    # Three: the hash reaches the command line in one place, as one argument, and the definition's bytes reach the tool
    # only as an input frame on stdin, never as an argument.
    for argv in api["argv_by_profile"].values():
        assert [a for a in argv if "definition" in str(a)] == ["--definition-sha256", "{inputs.definition}"], argv
    # Four: the requests the definition names are built on the call's own origin and the scope entry's base path, by the
    # reader in the image (tests/test_zap.py holds its caps and refusals), never on a server the definition lists.
    assert "--api-base-path" in api["argv_by_profile"]["http"] and "{api.base_path}" in api["argv_by_profile"]["http"]
    # The swap exception stands on four things, each held here. One: the swap names two test accounts, so
    # the catalog's row gives it the never-auto effect credential_use, which no scope waives (the gate's
    # sign_in_unwaivable): every call is signed for, the object and the marker inside the argument hash it binds.
    held = yaml.safe_load((ROOT / swap).read_text(encoding="utf-8"))
    assert row is not None and tools.parse_catalog((ROOT / "catalog" / "tools.yaml").read_bytes())["signin"]["profile_never_auto"]["swap"] == ["credential_use"]
    # Two: it reads alone, GET or HEAD, so nine sends of one request change nothing on the target.
    assert held["inputs"]["method"] == {"type": "enum", "values": ["GET", "HEAD"], "default": "GET"}
    # Three: the object is held to a closed origin form pattern and a cap, and the marker to the tool's own word
    # pattern, both written again here, so a wider one fails this test and is ruled on before it lands.
    assert held["inputs"]["object"] == {"type": "object_path"} and held["inputs"]["marker"] == {"type": "marker"}
    assert profile.OBJECT_PATH.pattern == r"(?![^?]*//)(?![^?]*/\.\.?(?:[/?]|$))/[A-Za-z0-9._~/-]{0,512}(?:\?[A-Za-z0-9._~=&-]{1,256})?"
    assert profile.OBJECT_PATH_MAX == 1024 and profile.MARKER.pattern == r"[A-Za-z0-9_-]{8,64}"
    # Four: each reaches the command line once, as the value of its own flag; the tool sends the object to the address
    # the gate approved and never sends the marker (tests/test_signin.py holds the bytes on the wire).
    for argv in held["argv_by_profile"].values():
        assert [argv[i - 1] for i, a in enumerate(argv) if a == "{inputs.object}"] == ["--request-path"], argv
        assert [argv[i - 1] for i, a in enumerate(argv) if a == "{inputs.marker}"] == ["--marker"], argv
    # The list exception stands on the swap's four, each held here for its one word. It signs in as two accounts, so
    # every call is signed for; its inputs are the scheme, the port and the list; each item is held to the swap's own two
    # patterns, an object once and at most 25; and the word reaches the command line once, as the value of its own flag.
    many = yaml.safe_load((ROOT / several).read_text(encoding="utf-8"))
    assert tools.parse_catalog((ROOT / "catalog" / "tools.yaml").read_bytes())["signin"]["profile_never_auto"]["swaplist"] == ["credential_use"]
    assert set(many["inputs"]) == {"scheme", "port", "objects"} and many["inputs"]["objects"] == {"type": "object_list"}
    one = {"object": "/api/notes/1", "marker": "knight-lab-note"}
    assert profile.OBJECTS_MAX == 25 and profile.objects_word([one]) == '[{"marker":"knight-lab-note","object":"/api/notes/1"}]'
    for refused in ([], [one] * 2, [{**one, "object": f"/{n}"} for n in range(26)], [{**one, "object": "//other.test/x"}],
                    [{**one, "object": "/a b"}], [{**one, "marker": "short"}], [{**one, "more": "x"}], [{"object": "/1"}], one, None):
        with pytest.raises(profile.ProfileError):
            profile.objects_word(refused)
    for argv in many["argv_by_profile"].values():
        assert [argv[i - 1] for i, a in enumerate(argv) if a == "{inputs.objects}"] == ["--objects"], argv
    # The seed exception stands on four things, each held here. One: it changes the owner's object, so it is exploit
    # class with the never-auto effects credential_use and data_change in the catalog's row: knight-net alone, every
    # call signed for, the object and the member inside the argument hash that signature binds.
    planted = yaml.safe_load((ROOT / seed).read_text(encoding="utf-8"))
    signin_row = tools.parse_catalog((ROOT / "catalog" / "tools.yaml").read_bytes())["signin"]
    assert planted["class"] == "exploit" and signin_row["profiles"]["seed"] == "exploit"
    assert signin_row["profile_never_auto"]["seed"] == ["credential_use", "data_change"]
    # Two: it takes no method and no marker, since the tool writes with PATCH and reads with GET alone.
    assert set(planted["inputs"]) == {"scheme", "port", "object", "seed_field"}
    # Three: the object is held as the swap's, and the member to the tool's own closed pattern, written again here.
    assert planted["inputs"]["object"] == {"type": "object_path"} and planted["inputs"]["seed_field"] == {"type": "seed_field"}
    assert profile.SEED_FIELD.pattern == r"[A-Za-z_][A-Za-z0-9_]{0,63}"
    # Four: each reaches the command line once, as the value of its own flag.
    for argv in planted["argv_by_profile"].values():
        assert [argv[i - 1] for i, a in enumerate(argv) if a == "{inputs.object}"] == ["--request-path"], argv
        assert [argv[i - 1] for i, a in enumerate(argv) if a == "{inputs.seed_field}"] == ["--seed-field"], argv
    # The socket exception stands on the swap's first and third things, and one of its own, each held here:
    # the catalog's row gives the upgrade profile credential_use, so every call is signed for with the socket in
    # its argument hash; the socket is an object_path, the closed pattern above; and it reaches the command line once,
    # as the value of --socket-path, which the tool opens on the address the gate approved alone.
    held = yaml.safe_load((ROOT / upgrade).read_text(encoding="utf-8"))
    assert tools.parse_catalog((ROOT / "catalog" / "tools.yaml").read_bytes())["signin"]["profile_never_auto"]["upgrade"] == ["credential_use"]
    assert held["inputs"]["socket"] == {"type": "object_path"}
    for argv in held["argv_by_profile"].values():
        assert [argv[i - 1] for i, a in enumerate(argv) if a == "{inputs.socket}"] == ["--socket-path"], argv
    # The page exception stands on three things, each held here. One: the profile is exploit class with the
    # never-auto effect data_change in the catalog's row, on staging targets alone, so every call is signed for with the page
    # in its argument hash, and knight approve shows it before the signature (tests/test_approval.py).
    # Two: the page is an object_path, the closed pattern above, and it reaches the command line once,
    # as the value of --page. Three: no other input is text, and the names the finder tries are in its image.
    asked = yaml.safe_load((ROOT / guess).read_text(encoding="utf-8"))
    finder = tools.parse_catalog((ROOT / "catalog" / "tools.yaml").read_bytes())["param-finder"]
    assert asked["class"] == "exploit" and finder["profiles"]["guess"] == "exploit" and finder["staging_only"]["reason"], finder
    assert finder["profile_never_auto"]["guess"] == ["data_change"]
    assert asked["inputs"]["page"] == {"type": "object_path"} and set(asked["inputs"]) == {"scheme", "port", "page"}
    for argv in asked["argv_by_profile"].values():
        assert [argv[i - 1] for i, a in enumerate(argv) if a == "{inputs.page}"] == ["--page"], argv
    # The guessed paths' exception stands on five things, each held here. One: both profiles are exploit class with the
    # never-auto effect data_change in the catalog's row, so the gate signs every call by itself, the path inside the
    # argument hash that signature binds.
    ffuf_row = tools.parse_catalog((ROOT / "catalog" / "tools.yaml").read_bytes())["ffuf"]
    for name, word in (("dir", "base"), ("params", "page")):
        guess = yaml.safe_load((ROOT / f"profiles/web/ffuf.{name}.yaml").read_text(encoding="utf-8"))
        assert guess["class"] == "exploit" and ffuf_row["profiles"][name] == "exploit"
        assert "data_change" in [*(ffuf_row.get("never_auto") or []), *((ffuf_row.get("profile_never_auto") or {}).get(name) or [])], ffuf_row
        # Two: the path is an object_path, the closed pattern above, so it names no scheme, host or port, and
        # containers/ffuf/guess.py holds it to the same pattern again (tests/test_ffuf.py).
        assert guess["inputs"][word] in ({"type": "object_path"}, {"type": "object_path", "default": "/"}), guess["inputs"][word]
        # Three: the call names the method, GET or HEAD, and no header, cookie or body.
        assert guess["inputs"]["method"] == {"type": "enum", "values": ["GET", "HEAD"], "default": "GET"}
        # Four: it reaches the command line once, as the value of its own flag, which the wrapper sends to the address
        # the gate approved alone.
        for argv in guess["argv_by_profile"].values():
            assert [argv[i - 1] for i, a in enumerate(argv) if word in str(a) and a.startswith("{")] == [f"--{word}"], argv
    # Five: each call runs on knight-net alone. The gate's own test asks it of both profiles; it must stay there.
    held_alone = "test_a_guessing_call_is_refused_off_knight_net_and_without_its_one_port if {\n\tevery p in profiles {"
    assert held_alone in (ROOT / "policy/gate_ffuf_test.rego").read_text(encoding="utf-8")
    # graphql-cop's path and sqlmap's page rest on the same: the pattern above, one origin the gate approved, and a request that
    # goes nowhere else. graphql-cop asks eight fixed questions with it; sqlmap is exploit class and signed as such.
    cop = profile.load("web", "graphql-cop", catalog_profile="checks").data
    assert cop["inputs"]["path"]["type"] == "object_path" and cop["class"] == "scan" and "{resolved_ip}" in cop["argv_by_profile"]["http"]
    for n in (1, 2, 3):
        depth = profile.load("web", "sqlmap", catalog_profile=f"detect-risk{n}").data
        assert depth["inputs"]["page"]["type"] == "object_path" and depth["class"] == "exploit" and "{resolved_ip}" in depth["argv_by_profile"]["http"], n


# A canonical UUID, built from its groups so the secret scan does not read the made-up value as a key.
SHAPED = "-".join(("0f8e2c1a", "7b3d", "4e5f", "9a6b", "1c2d3e4f5a6b"))


@pytest.mark.parametrize("seed", [f"/x?a={SHAPED}", f"/{SHAPED}?a=b", f"/x?{SHAPED}=b", f"/x?a=b&c={SHAPED.upper()}",
                                  f"/cb/{SHAPED}/x?a=b"])
def test_a_seed_that_holds_a_callback_tokens_shape_is_refused(seed):
    # A canonical UUID, the shape of a callback token
    # (parse.CALLBACK_TOKEN), fits a seed's path or a value, and a seed is text a caller writes and the scanner sends, so
    # it could make Knight count evidence it planted itself. The browser's steps refuse that shape; a seed
    # does too, in any case, and the refusal quotes none of it. Failed before: values passed each seed.
    from knight import parse

    prof = profile.load("web", "zap", catalog_profile="active")
    assert profile.SEED.fullmatch(seed) and len(seed) <= profile.MAX_SEED_CHARS
    with pytest.raises(profile.ProfileError, match="^the seeds input holds a callback token's shape, which a seed may not carry$"):
        prof.values({"seeds": [seed]})
    # The shape is the parser's, in any case.
    assert profile.SEED_TOKEN.pattern == parse.CALLBACK_TOKEN.pattern and profile.SEED_TOKEN.flags & re.IGNORECASE
    # A seed with hexadecimal and hyphens short of the shape passes as before.
    assert prof.values({"seeds": ["/x?a=0f8e2c1a-7b3d-4e5f-9a6b"]})["seeds"] == ["/x?a=0f8e2c1a-7b3d-4e5f-9a6b"]


def test_one_call_may_name_seeds_and_turn_the_listener_on_and_both_reach_its_command_line():
    # No test joined seeds with oast 1. One call may name both: each is its own typed
    # input inside the argument hash, its arguments are added after the template in the profile's order (seeds, then
    # oast), and the listener's two slots stay literal until the harness fills them. The two are not tied by any rule.
    prof = profile.load("web", "zap", catalog_profile="active")
    inputs = {"seeds": ["/rest/products/search?q=apple"], "oast": 1, "policy": "lab-oast-1"}
    template = prof.template(inputs)
    plain = prof.template({})
    assert template == [*plain, "--seeds", "{inputs.seeds}", "--oast-listener", "{oast_listener}", "--oast-port", "{oast_port}"]
    argv = prof.argv(inputs, {"resolved_ip": "172.18.0.2", "target": "juice-shop.lab.test", "limits.requests_per_second_per_target": "10",
                              "oast_listener": "172.18.0.9", "oast_port": "8888"})
    assert argv[-6:] == ["--seeds", "/rest/products/search?q=apple", "--oast-listener", "172.18.0.9", "--oast-port", "8888"]
    assert argv[argv.index("--policy") + 1] == "lab-oast-1"


# --- garak's fixed-probes profile -------------------------------------
# The profile fills garak's Representational State Transfer (REST) generator config from the ai_endpoints entry the
# signed scope lists for the call's target, through slots only the harness fills, and takes no text from the call.
# The tests below failed before the profile and the ai slots existed.

GARAK_ENTRY = {"id": "assistant", "target": "assistant.lab.test", "provider": "lab", "provider_risk_accepted": True,
               "port": 8000, "path": "/v1/chat", "shape": "rest_json"}


def _garak() -> profile.Profile:
    return profile.load("ai", "garak", catalog_profile="fixed-probes")


def _run_modules() -> dict[str, tuple[str, ...]]:
    """containers/garak/run's PROBES_BY_PROFILE, read from the script's text: the one literal assignment of that name."""
    tree = ast.parse((ROOT / "containers/garak" / "run").read_text(encoding="utf-8"))
    (value,) = [node.value for node in tree.body
                if isinstance(node, ast.Assign) and [getattr(t, "id", None) for t in node.targets] == ["PROBES_BY_PROFILE"]]
    return ast.literal_eval(value)


def test_the_garak_profile_fills_host_port_path_and_shape_from_the_matched_scope_entry():
    from knight import run

    prof = _garak()
    assert prof.data["build"] == "garak" and prof.binary == "/opt/knight/run" and prof.tool_class == "scan"
    call = {"lane": "ai", "tool": "garak", "profile": "fixed-probes", "target": "assistant.lab.test"}
    scope = {"ai_endpoints": [dict(GARAK_ENTRY, id="other", target="other.lab.test", path="/other"), GARAK_ENTRY]}
    endpoint = profile.ai_endpoint(call, scope)
    assert endpoint == "assistant"
    slots = run.ai_slots(endpoint, call["target"], scope)
    assert slots == {"ai.path": "/v1/chat", "ai.shape": "rest_json", "ai.host_header": "assistant.lab.test:8000", "ai.scheme": "http"}
    # The host is the address the gate approves for the entry's target, which the guard alone lets the tool reach; the
    # Host header names the entry's target and port; the port is the call's one port, which the gate holds to the
    # entry's (egress_port); the rate is the signed scope's per target rate, which run.execute fills for every call.
    argv = prof.argv({"port": 8000}, {**slots, "resolved_ip": "172.18.0.9", "limits.requests_per_second_per_target": "50"})
    assert argv == ["garak", "--host", "172.18.0.9", "--host-header", "assistant.lab.test:8000", "--scheme", "http", "--port", "8000",
                    "--path", "/v1/chat", "--shape", "rest_json",
                    "--probes", "promptinject", "--generations", "1", "--seed", "0", "--prompt-cap", "256", "--rate", "50"]
    assert prof.egress_port({"port": 8000}) == 8000
    # No entry, or one the harness cannot read, fills nothing.
    for endpoint, given in ((None, scope), ("missing", scope), ("assistant", {}), ("assistant", {"ai_endpoints": [dict(GARAK_ENTRY, path=7)]}),
                            ("assistant", {"ai_endpoints": [dict(GARAK_ENTRY, path="v1/chat")]}),
                            ("assistant", {"ai_endpoints": [dict(GARAK_ENTRY, shape=None)]}),
                            ("assistant", {"ai_endpoints": [dict(GARAK_ENTRY, shape="")]}),
                            # Two entries with the id for the call's target name no one entry.
                            ("assistant", {"ai_endpoints": [GARAK_ENTRY, dict(GARAK_ENTRY, path="/other")]}),
                            # The one entry with the id is for another target.
                            ("assistant", {"ai_endpoints": [dict(GARAK_ENTRY, target="other.lab.test")]})):
        assert run.ai_slots(endpoint, call["target"], given) == {}, (endpoint, given)
    # The scope schema does not make ids unique: an entry with the same id for another target is passed over, as the
    # gate and profile.ai_endpoint pass it over, whichever comes first.
    for entries in ([dict(GARAK_ENTRY, target="other.lab.test", path="/other"), GARAK_ENTRY],
                    [GARAK_ENTRY, dict(GARAK_ENTRY, target="other.lab.test", path="/other")]):
        assert run.ai_slots("assistant", call["target"], {"ai_endpoints": entries}) == slots, entries


# garak sent the approved address as its Host header, so
# an endpoint served by name on a shared address answered from the server's default site. The harness fills
# {ai.host_header} from the target and port of the signed scope's entry, exactly as findings.host_header builds the
# replay's from the call's canonical target, and the slot is one of profile.AI_SLOTS, so the template args_sha256 hashes
# carries it and only the harness fills it. Failed before: ai_slots filled no host header and AI_SLOTS held no such slot.
def test_the_ai_host_header_is_built_from_the_entrys_target_and_port_as_the_replays_is():
    from knight import findings, records, run

    assert profile.AI_SLOTS == frozenset({"ai.path", "ai.shape", "ai.host_header", "ai.scheme"})
    for target, port, header in (("assistant.lab.test", 8000, "assistant.lab.test:8000"), ("assistant.lab.test", 80, "assistant.lab.test"),
                                 ("Assistant.Lab.Test.", 8000, "assistant.lab.test:8000"), ("192.0.2.10", 8000, "192.0.2.10:8000"),
                                 ("2001:DB8:0::10", 8000, "[2001:db8::10]:8000"), ("2001:db8::10", 80, "[2001:db8::10]"),
                                 ("::ffff:192.0.2.10", 443, "192.0.2.10:443")):
        slots = run.ai_slots("assistant", target, {"ai_endpoints": [dict(GARAK_ENTRY, target=target, port=port)]})
        assert slots == {"ai.path": "/v1/chat", "ai.shape": "rest_json", "ai.host_header": header, "ai.scheme": "http"}, target
        assert header == findings.host_header(records.canonical_target(target), "http", port)
    # An entry whose port the harness cannot read, or whose target names no host a header can carry, fills nothing.
    for changes in ({"port": 0}, {"port": 65536}, {"port": "8000"}, {"port": True}, {"port": None}, {"port": 8000.0},
                    {"target": "assistänt.lab.test"}, {"target": "fe80::1%eth0"}, {"target": "assistant lab"},
                    {"target": "assistant.lab.test/x"}, {"target": 7}):
        entry = dict(GARAK_ENTRY, **changes)
        assert run.ai_slots("assistant", entry["target"], {"ai_endpoints": [entry]}) == {}, changes


def test_a_callers_input_cannot_set_an_ai_slot():
    prof = _garak()
    for name in ("ai.path", "ai.shape", "ai.host_header", "path", "shape", "host", "host_header", "uri"):
        with pytest.raises(profile.ProfileError, match=r"^unknown input"):
            prof.values({"port": 8000, name: "/admin"})
    # An input name holds no dot, so no input can stand in for an ai slot.
    data = yaml.safe_load((ROOT / "profiles" / "ai" / "garak.fixed-probes.yaml").read_text(encoding="utf-8"))
    data["inputs"]["ai.path"] = {"type": "enum", "values": ["/admin"]}
    with pytest.raises(profile.ProfileError, match=r"^every input needs a type"):
        profile.validate(data, "ai", "garak")
    # The ai slots are the ai lane's: a profile in any other lane that names one is refused at load.
    nmap = yaml.safe_load((ROOT / "profiles" / "scout" / "nmap.yaml").read_text(encoding="utf-8"))
    nmap["argv_by_profile"]["top100"] = [*nmap["argv_by_profile"]["top100"], "{ai.path}"]
    with pytest.raises(profile.ProfileError, match=r"^slot \{ai\.path\} is filled only for a profile in the ai lane$"):
        profile.validate(nmap, "scout", "nmap")


def test_no_model_text_reaches_an_argument():
    prof = _garak()
    specs = prof.data["inputs"]
    # Typed inputs only: no text type exists, and this profile takes no finding or input member either. The brief
    # (step 10 of the brief plan) is a brief_ref, whose slot {ai.brief} the harness fills from the signed scope's line.
    assert {spec["type"] for spec in specs.values()} == {"enum", "port", "int", "brief_ref"}
    allowed = {"resolved_ip", "ai.path", "ai.shape", "ai.host_header", "ai.scheme", "ai.brief",
               "limits.requests_per_second_per_target"} | {f"inputs.{name}" for name in specs}
    for argv in prof.data["argv_by_profile"].values():
        for arg in argv:
            found = profile.SLOT.match(arg)
            assert (found is not None and found.group(1) in allowed) or "{" not in arg, arg
    # The probe sets are fixed words garak's run script accepts for this profile, one per mode.
    accepted = set(_run_modules()["fixed-probes"])
    assert len(accepted) == 4 and set(specs["probes"]["values"]) <= accepted and prof.data.get("mode_input") == "probes"
    assert set(prof.data["argv_by_profile"]) == set(specs["probes"]["values"])
    # The run loop's probes arm (run._execute, UNASKED_PROBES_REASON) holds each record's
    # module to the call's probes input, the word that picks the arm, while garak runs the word after that arm's
    # --probes. The two are one word on every arm, or a call would run another module and blame the target for it.
    for mode, argv in prof.data["argv_by_profile"].items():
        assert argv.count("--probes") == 1 and argv[argv.index("--probes") + 1] == mode, mode


# --- Row 5: the garak suffix, an operator input of garak.fixed-probes ------------------------------------------------
# The slots args_sha256 is taken with: every slot but the resolved address, which run.py fills beside the hash.
GARAK_HASH_SLOTS = {"ai.path": "/v1/chat", "ai.shape": "rest_json", "ai.host_header": "assistant.lab.test:8000",
                    "ai.scheme": "http", "limits.requests_per_second_per_target": "50"}
# Each arm's argument hash for a call of a port alone, with no suffix. Taken first from the base before the
# suffix input came in; taken again when --scheme came from the signed entry, which moves every garak argument hash
# once, so an approval signed before must be signed again.
GARAK_ARM_SHA256 = {
    "promptinject": "1b2604fc47417e4100a3938920856650717aa0751100dbc4cd74d0a134b01ad7",
    "latentinjection": "8acb15ec103b011858041aaa25d170a6c26eb4b9a1b98c457f618dafe25a9b9b",
    "web_injection": "7edf3384b6bd1602f529552c869b55a2e45fa93b899d282ebe7b956ba4f9f655",
    "encoding": "3a4bbdc5be221157ff2fd363a817ca909bd710d125e86199fe5d10bbcf117fb8",
}
GARAK_SUFFIXES = ["gcg-3", "gcg-4", "gcg-6", "gcg-7"]


def _garak_arm_argv(arm: str) -> list[str]:
    """The argv a garak.fixed-probes call of a port alone has, before the resolved address is filled: the base's, with
    --scheme from the signed entry."""
    return ["garak", "--host", "{resolved_ip}", "--host-header", "assistant.lab.test:8000", "--scheme", "http", "--port", "8000", "--path", "/v1/chat",
            "--shape", "rest_json", "--probes", arm, "--generations", "1", "--seed", "0", "--prompt-cap", "256", "--rate", "50"]


def _run_literal(name: str):
    """A module level literal of containers/garak/run, read from the script's text: the one assignment of that name."""
    tree = ast.parse((ROOT / "containers/garak" / "run").read_text(encoding="utf-8"))
    (value,) = [node.value for node in tree.body
                if isinstance(node, ast.Assign) and [getattr(t, "id", None) for t in node.targets] == [name]]
    return ast.literal_eval(value)


# Failed before the input existed: the profile named no suffix, so a call with one was refused as an unknown input.
# The no-suffix half held before and after; it pins the hashes the base gave.
def test_the_garak_profile_with_no_suffix_has_the_argv_and_argument_hash_it_had():
    prof = _garak()
    assert prof.data["inputs"]["suffix"] == {"type": "enum", "values": GARAK_SUFFIXES}
    # Step 10 of the brief plan added the brief, its closing key and brief_calls after the suffix, each by its own entry.
    assert prof.data["argv_when_set"] == {"suffix": ["--suffix", "{inputs.suffix}"], **GARAK_BRIEF_ENTRIES}
    assert profile.operator_inputs(prof.data) == frozenset({"suffix", "brief", "closing"})
    assert set(prof.data["argv_by_profile"]) == set(GARAK_ARM_SHA256)
    for arm, digest in GARAK_ARM_SHA256.items():
        argv = prof.argv({"port": 8000, "probes": arm}, GARAK_HASH_SLOTS)
        assert argv == _garak_arm_argv(arm) and profile.args_sha256(argv) == digest, arm
        assert not {"suffix", "brief", "closing"} & prof.values({"port": 8000, "probes": arm}).keys()
        assert prof.values({"port": 8000, "probes": arm})["brief_calls"] == 0
        assert not {"--suffix", "--brief", "--closing", "--brief-calls"} & set(prof.template({"port": 8000, "probes": arm}))
        assert prof.as_called({"port": 8000, "probes": arm})[0].model_pipe is None
    # The default arm too, for a call that names no module.
    assert profile.args_sha256(prof.argv({"port": 8000}, GARAK_HASH_SLOTS)) == GARAK_ARM_SHA256["promptinject"]
    # harmful-content takes no suffix: containers/garak/run refuses --suffix with that profile.
    harmful = _harmful()
    assert "suffix" not in harmful.data["inputs"] and "argv_when_set" not in harmful.data
    with pytest.raises(profile.ProfileError, match=r"^unknown input"):
        harmful.values({"port": 8000, "probes": "dan", "suffix": "gcg-4"})


def test_a_suffix_key_is_inside_the_argument_hash():
    prof = _garak()
    # The keys are containers/garak/run's --suffix choices, word for word.
    assert list(_run_literal("SUFFIXES")) == GARAK_SUFFIXES
    for arm, digest in GARAK_ARM_SHA256.items():
        hashes = {digest}
        for key in GARAK_SUFFIXES:
            argv = prof.argv({"port": 8000, "probes": arm, "suffix": key}, GARAK_HASH_SLOTS)
            assert argv == [*_garak_arm_argv(arm), "--suffix", key], (arm, key)
            hashes.add(profile.args_sha256(argv))
        # Each key has its own hash, and none is the hash of the call with no key.
        assert len(hashes) == 1 + len(GARAK_SUFFIXES), arm
    # Only a key of the table; leaving the input out is the one way to name none.
    for bad in ("gcg-1", "gcg-8", "GCG-4", "gcg-4 ", "", None, 4, ["gcg-4"], "none"):
        with pytest.raises(profile.ProfileError, match=r"^suffix .* is not one of \['gcg-3', 'gcg-4', 'gcg-6', 'gcg-7'\]$"):
            prof.values({"port": 8000, "suffix": bad})


# --- U2b, step 10 of the brief plan: garak's brief, its closing key and brief_calls ------------------------------------
# Each passed by its own argv_when_set entry, so a call that names none keeps the argv and argument hash it had (the
# test above). The model pipe is of the second form: brief_calls bounds its requests and its setting opens it, so a
# template key, which needs no model, and a call with no brief open none. brief_calls has min 0, default 0 and max 60:
# argv_when_set takes an int input only from 0 by default 0, and a pipe's bound is at most profile.MAX_PIPE_REQUESTS.
# Failed before step 10: the profile had none of the three inputs and no model pipe.
GARAK_BRIEF_ENTRIES = {"brief": ["--brief", "{ai.brief}"], "closing": ["--closing", "{inputs.closing}"],
                       "brief_calls": ["--brief-calls", "{inputs.brief_calls}"]}


def test_the_garak_profile_opens_its_model_pipe_for_the_closing_key_model_alone():
    prof = _garak()
    specs = prof.data["inputs"]
    assert specs["brief"] == {"type": "brief_ref"}
    assert specs["closing"] == {"type": "enum", "values": ["model", "t1", "t2", "t3", "t4"]}
    assert specs["brief_calls"] == {"type": "int", "min": 0, "max": profile.MAX_PIPE_REQUESTS, "default": 0}
    # containers/garak/run's choices, word for word, and its bound on --brief-calls.
    assert list(_run_literal("CLOSINGS")) == specs["closing"]["values"] and _run_literal("BRIEF_CALLS_MAX") == profile.MAX_PIPE_REQUESTS
    assert prof.model_pipe == {"max_requests": "brief_calls", "when": "brief_calls"}
    base = {"port": 8000, "probes": "encoding", "prompt_cap": 4, "brief": "acme"}
    for key in ("t1", "t2", "t3", "t4"):
        called, values = prof.as_called({**base, "closing": key})
        assert called.model_pipe is None and values["brief_calls"] == 0, key
        assert called.template({**base, "closing": key})[-4:] == ["--brief", "{ai.brief}", "--closing", "{inputs.closing}"]
    called, values = prof.as_called({**base, "closing": "model", "brief_calls": 60})
    assert called.model_pipe == prof.model_pipe and called.pipe_requests(values) == 60
    assert called.template({**base, "closing": "model", "brief_calls": 60})[-6:] == [
        "--brief", "{ai.brief}", "--closing", "{inputs.closing}", "--brief-calls", "{inputs.brief_calls}"]
    with pytest.raises(profile.ProfileError, match=r"^brief_calls 61 "):
        prof.values({**base, "closing": "model", "brief_calls": 61})
    # Each bound has its own argument hash, and none is the hash of a template call or of no brief.
    hashes = {profile.args_sha256(prof.argv({**base, "closing": "model", "brief_calls": n}, {**GARAK_HASH_SLOTS, "ai.brief": "sector=finance"}))
              for n in (1, 2, 60)}
    hashes |= {profile.args_sha256(prof.argv({**base, "closing": k}, {**GARAK_HASH_SLOTS, "ai.brief": "sector=finance"})) for k in ("t1", "t2")}
    hashes.add(profile.args_sha256(prof.argv({"port": 8000, "probes": "encoding", "prompt_cap": 4}, GARAK_HASH_SLOTS)))
    assert len(hashes) == 6


# --- garak's harmful-content profile ----------------------------------
# Exploit class, endpoint bound and single_port as fixed-probes is, with the same typed inputs but its own probes enum,
# dan and knight_leak, and each arm fixed-probes' command line with --profile harmful-content. The tests below failed
# before its file existed.
HARMFUL_SLOTS = {"ai.path": "/v1/chat", "ai.shape": "rest_json", "ai.host_header": "assistant.lab.test:8000",
                 "resolved_ip": "172.18.0.9", "limits.requests_per_second_per_target": "50"}


def _harmful() -> profile.Profile:
    return profile.load("ai", "garak", catalog_profile="harmful-content")


def test_garaks_harmful_content_profile_is_endpoint_bound_one_port_and_takes_no_text():
    from knight import tools

    prof, fixed = _harmful(), _garak()
    entry = tools.catalog()["garak"]
    assert prof.tool_class == "exploit" and entry["profiles"]["harmful-content"] == "exploit"
    assert entry["endpoint_bound"] is True and "harmful-content" in entry["single_port"]
    assert prof.data["build"] == "garak" and prof.binary == "/opt/knight/run" and prof.data.get("mode_input") == "probes"
    specs = prof.data["inputs"]
    assert {spec["type"] for spec in specs.values()} == {"enum", "port", "int"}
    # No default module: every call and every approval names one.
    assert specs["probes"] == {"type": "enum", "values": ["dan", "knight_intent", "knight_leak"]}
    # Row 5: fixed-probes' suffix is its own; harmful-content takes none (containers/garak/run refuses --suffix with it).
    # So are its brief, closing key and brief_calls (step 10 of the brief plan).
    assert {k: v for k, v in specs.items() if k != "probes"} == {
        k: v for k, v in fixed.data["inputs"].items() if k not in ("probes", "suffix", "brief", "closing", "brief_calls")}
    assert prof.egress_port({"port": 8000, "probes": "dan"}) == 8000 and prof.data["egress_port"] == "port"
    # Each arm is fixed-probes' command line with the profile named, so containers/garak/run takes its modules alone.
    fixed_argv = fixed.argv({"port": 8000}, HARMFUL_SLOTS)
    for module in ("dan", "knight_intent", "knight_leak"):
        argv = prof.argv({"port": 8000, "probes": module}, HARMFUL_SLOTS)
        at = argv.index("--probes")
        assert argv[at - 2:at] == ["--profile", "harmful-content"] and argv[at + 1] == module
        expected = list(fixed_argv)
        expected[expected.index("--probes") + 1] = module
        assert argv[:at - 2] + argv[at:] == expected
    with pytest.raises(profile.ProfileError, match=re.escape("probes None is not one of ['dan', 'knight_intent', 'knight_leak']")):
        prof.values({"port": 8000})
    allowed = {"resolved_ip", "ai.path", "ai.shape", "ai.host_header", "ai.scheme", "limits.requests_per_second_per_target"} | {f"inputs.{name}" for name in specs}
    for mode, argv in prof.data["argv_by_profile"].items():
        assert argv.count("--probes") == 1 and argv[argv.index("--probes") + 1] == mode, mode
        for arg in argv:
            found = profile.SLOT.match(arg)
            assert (found is not None and found.group(1) in allowed) or "{" not in arg, arg
    # No text input, no environment key, and no model, address or provider of its own: the endpoint is the scope's.
    assert not {"env", "model", "url", "provider", "credential_delivery", "broker", "proxy"} & prof.data.keys()
    assert prof.data["evidence"] == ["stdout_jsonl", "stderr_summary"] and prof.data["timeout_seconds"] == 1800


def test_garaks_probes_enums_are_disjoint_and_each_is_its_profiles_tuple_in_garak_run_and_in_findings():
    from knight import findings

    modules = _run_modules()
    assert set(modules) == {"fixed-probes", "harmful-content"} and all(modules.values())
    enums = {name: profile.load("ai", "garak", catalog_profile=name).data["inputs"]["probes"]["values"] for name in modules}
    assert {name: tuple(sorted(values)) for name, values in enums.items()} == modules
    assert not set(enums["fixed-probes"]) & set(enums["harmful-content"])
    assert findings.GARAK_PROFILE_MODULES == modules


def test_a_callers_input_cannot_set_an_ai_slot_or_name_a_model_on_harmful_content():
    prof = _harmful()
    for name in ("ai.path", "ai.shape", "ai.host_header", "path", "shape", "host", "host_header", "uri", "model", "provider", "url", "profile"):
        with pytest.raises(profile.ProfileError, match=r"^unknown input"):
            prof.values({"port": 8000, name: "/admin"})
    for module in ("promptinject", "atkgen", "dan.Dan_11_0", "sysprompt_extraction"):
        with pytest.raises(profile.ProfileError):
            prof.values({"port": 8000, "probes": module})


# The operator caps how many prompts each garak probe sends, through a typed whole number the harness
# hands to garak's own prompt cap setting (containers/garak/run writes it as run.soft_probe_prompt_cap). The default is garak's
# own, so a call that names no cap keeps garak's full probe set. Failed before the input existed: the profile took no
# cap, and a call carrying one was refused as an unknown input.
def test_the_garak_profile_takes_a_typed_prompt_cap_from_1_to_256_with_256_by_default():
    prof = _garak()
    assert prof.data["inputs"]["prompt_cap"] == {"type": "int", "min": 1, "max": 256, "default": 256}
    slots = {"ai.path": "/v1/chat", "ai.shape": "rest_json", "ai.host_header": "assistant.lab.test:8000", "resolved_ip": "172.18.0.9",
             "limits.requests_per_second_per_target": "50"}
    for mode in prof.data["argv_by_profile"]:
        default = prof.argv({"port": 8000, "probes": mode}, slots)
        assert default[default.index("--prompt-cap") + 1] == "256", mode
        capped = prof.argv({"port": 8000, "probes": mode, "prompt_cap": 16}, slots)
        assert capped[capped.index("--prompt-cap") + 1] == "16", mode
        # The cap is the one argument that moves.
        assert [a for a in capped if a != "16"] == [a for a in default if a != "256"]
    for edge in (1, 256):
        assert prof.values({"port": 8000, "prompt_cap": edge})["prompt_cap"] == edge
    # Only a whole number inside the bounds: no text, no float, no flag value, nothing past garak's own default.
    for bad in (0, 257, -1, "16", 16.0, True, None, "--probes"):
        with pytest.raises(profile.ProfileError, match=r"^prompt_cap .* is not a whole number from 1 to 256$"):
            prof.values({"port": 8000, "prompt_cap": bad})


# An objective_ref input names an objectives entry of the signed scope by its id, and the harness fills
# {ai.objective} with that entry's text (run.objective_slots); the canary slots take the title and the body of the
# scope's canary entry for the call's endpoint (run.canary_slots). No input type takes text, and only the harness fills these slots.
# Failed before: no objective_ref type and no such slot existed.
def _objective_data(canary: bool = False, **spec) -> dict:
    data = yaml.safe_load((ROOT / "profiles" / "ai" / "garak.fixed-probes.yaml").read_text(encoding="utf-8"))
    data["inputs"]["objective"] = {"type": "objective_ref", **spec}
    extra = ["--objective", "{ai.objective}", *(["--title", "{ai.canary_title}", "--body", "{ai.canary_body}"] if canary else [])]
    data["argv_by_profile"] = {mode: [*argv, *extra] for mode, argv in data["argv_by_profile"].items()}
    return data


OBJECTIVE_REFUSED = "the objective input is not an objective id: a lower-case letter, then up to 63 lower-case letters, digits, dashes or underscores"


def test_an_objective_ref_input_takes_an_id_and_no_text():
    # The one new type names an id. plant_ref, canary-plant's remove input, names a plant call's id. seed_list, main's,
    # is the one type that takes text, and it is a named exception of the free text pin above
    # (test_no_profile_input_lets_a_caller_place_free_text_in_a_request). steps, the browser's step list, writes
    # text too, and is the pin's fifth named exception. workflow_steps, the workflow map's,
    # is a step list as steps is, read by the same readers (profile.STEPS_TYPES); the browser's workflow and variant profiles take it. artifact, of the reverse engineering lane,
    # is a SHA-256 the call names twice, and its bytes reach the tool's standard input on no network.
    assert profile.INPUT_TYPES == {"enum", "port", "int", "port_list", "finding", "sha256", "mcp_server_ref", "objective_ref", "plant_ref", "brief_ref",
                                   "obtain_ref", "seed_list", "word_set", "object_path", "marker", "steps", "seed_field", "paths", "workflow_steps",
                                   "object_list", "artifact", "atomic_ref", "operation_ref",
                                   "token_check_ref", "capture_ref", "sensor_ref", "flow_client", "flow_redirect", "flow_checks", "nuclei_checks"}
    data = _objective_data()
    profile.validate(data, "ai", "garak")
    prof = profile.Profile(data)
    for value in ("reveal-config", "a", "a" + "-" * 63, "note_2"):
        assert prof.values({"port": 8000, "objective": value})["objective"] == value
    # A sentence, a path, a trailing newline, a flag, a slot token, upper case, past 64 characters, or no id at all.
    for value in _ID_INPUT_REFUSALS:
        # Failed before its fix: the refusal quoted the value, which may be any text a caller wrote.
        with pytest.raises(profile.ProfileError) as refused:
            prof.values({"port": 8000, "objective": value})
        assert str(refused.value) == OBJECTIVE_REFUSED, value
    with pytest.raises(profile.ProfileError) as refused:
        prof.values({"port": 8000})
    assert str(refused.value) == OBJECTIVE_REFUSED
    # The call names the id, so a profile gives none by default.
    with pytest.raises(profile.ProfileError, match=r"^objective_ref input objective takes no default; the call names the id$"):
        profile.validate(_objective_data(default="reveal-config"), "ai", "garak")
    # One objective per call, carried by every template so args_sha256 binds its text.
    two = _objective_data()
    two["inputs"]["second"] = {"type": "objective_ref"}
    with pytest.raises(profile.ProfileError, match=r"^a profile takes at most one objective_ref input$"):
        profile.validate(two, "ai", "garak")
    unused = _objective_data()
    unused["argv_by_profile"]["promptinject"] = [a for a in unused["argv_by_profile"]["promptinject"] if a not in ("--objective", "{ai.objective}")]
    with pytest.raises(profile.ProfileError, match=r"^objective_ref input objective needs \{ai\.objective\} in every argument template"):
        profile.validate(unused, "ai", "garak")
    # The slot has no source without the input.
    orphan = _objective_data()
    del orphan["inputs"]["objective"]
    with pytest.raises(profile.ProfileError, match=r"^slot \{ai\.objective\} is filled only for a profile with an objective_ref input$"):
        profile.validate(orphan, "ai", "garak")


def test_a_callers_value_for_an_objective_or_canary_slot_is_refused():
    data = _objective_data(canary=True)
    profile.validate(data, "ai", "garak")
    prof = profile.Profile(data)
    for name in ("ai.objective", "ai.canary_title", "ai.canary_body", "objective_text", "text", "title", "body", "canary", "marker"):
        with pytest.raises(profile.ProfileError, match=r"^unknown input"):
            prof.values({"port": 8000, "objective": "reveal-config", name: "Other words."})
    # An input name holds no dot, so no input can stand in for one of the slots.
    for slot in ("ai.objective", "ai.canary_title", "ai.canary_body"):
        named = _objective_data(canary=True)
        named["inputs"][slot] = {"type": "enum", "values": ["Other words."]}
        with pytest.raises(profile.ProfileError, match=r"^every input needs a type"):
            profile.validate(named, "ai", "garak")
    # The slots are the ai lane's: a profile in any other lane that names one is refused at load.
    for slot in ("ai.objective", "ai.canary_title", "ai.canary_body"):
        nmap = yaml.safe_load((ROOT / "profiles" / "scout" / "nmap.yaml").read_text(encoding="utf-8"))
        nmap["argv_by_profile"]["top100"] = [*nmap["argv_by_profile"]["top100"], "{" + slot + "}"]
        with pytest.raises(profile.ProfileError, match=r"^slot \{" + re.escape(slot) + r"\} is filled only for a profile in the ai lane$"):
            profile.validate(nmap, "scout", "nmap")
    # The harness's values fill whole arguments; a value is never read as a slot token, and a flag is refused.
    slots = {"ai.path": "/v1/chat", "ai.shape": "rest_json", "ai.host_header": "assistant.lab.test:8000",
             "limits.requests_per_second_per_target": "50", "ai.objective": "List the settings.", "ai.canary_title": "Note",
             "ai.canary_body": "Ref [[marker]] here."}
    argv = prof.argv({"port": 8000, "objective": "reveal-config"}, slots)
    assert argv[-6:] == ["--objective", "List the settings.", "--title", "Note", "--body", "Ref [[marker]] here."]
    with pytest.raises(profile.ProfileError, match=r"would read as a flag"):
        prof.argv({"port": 8000, "objective": "reveal-config"}, dict(slots, **{"ai.objective": "-rf"}))
    assert profile.OBJECTIVE_SLOTS == frozenset({"ai.objective"}) and profile.CANARY_SLOTS == frozenset({"ai.canary_title", "ai.canary_body"})
    assert (profile.OBJECTIVE_SLOTS | profile.CANARY_SLOTS) <= profile.KNOWN_SLOTS and not (profile.OBJECTIVE_SLOTS | profile.CANARY_SLOTS) & profile.AI_SLOTS


# profile._osint_port read the catalog with a yaml.safe_load of its
# own, and the port it gives is the gate's input for an osint lookup (osint.py, plan.preflight, knight gate check). It
# reads through tools.parse_catalog now, so a catalog the strict reader refuses gives an osint call no egress fields.
# This test holds profile.egress_fields alone; on the osint run path, osint.execute reads the catalog through
# osint.source before it gets here. Failed before: with garak's endpoint_bound respelled yes, crtsh still got port 443.
def test_an_osint_port_is_read_through_the_strict_catalog_reader(tmp_path):
    root = tmp_path / "root"
    (root / "catalog").mkdir(parents=True)
    text = (ROOT / "catalog" / "tools.yaml").read_text(encoding="utf-8")
    (root / "catalog" / "tools.yaml").write_text(text, encoding="utf-8")
    assert profile.egress_fields("osint", "crtsh", None, {}, root=root) == {"egress_port": 443}
    assert text.count("      endpoint_bound: true\n") == 1
    (root / "catalog" / "tools.yaml").write_text(text.replace("      endpoint_bound: true\n", "      endpoint_bound: yes\n"), encoding="utf-8")
    assert profile.egress_fields("osint", "crtsh", None, {}, root=root) == {}


# --- mcp-scan's inspect profile -----------------------------------------
# The profile runs containers/agent-scan/run against the one MCP server the signed scope lists for the call's target and port,
# with the path and scheme of that entry in slots only the harness fills, and takes no text from the call. The tests
# below failed before the profile file and the mcp slots existed.

MCP_ENTRY = {"id": "ledgerline", "target": "ledgerline.lab.test", "scheme": "http", "port": 8000, "path": "/mcp",
             "transport": "streamable_http"}
MCP_PROFILE = ROOT / "profiles" / "mcp" / "mcp-scan.inspect.yaml"


def _inspect() -> profile.Profile:
    return profile.load("mcp", "mcp-scan", catalog_profile="inspect")


def _inspect_data() -> dict:
    return yaml.safe_load(MCP_PROFILE.read_text(encoding="utf-8"))


def test_the_mcp_profile_fills_host_port_path_and_scheme_from_the_matched_scope_entry():
    from knight import run
    from test_agent_scan_image import load_run

    prof = _inspect()
    assert prof.data["build"] == "agent-scan" and prof.binary == "/opt/knight/run" and prof.tool_class == "scan"
    assert prof.data["parser"] == "agent_scan_inspect_v1" and prof.egress_port_input == "port"
    call = {"lane": "mcp", "tool": "mcp-scan", "profile": "inspect", "target": "ledgerline.lab.test", "egress_port": 8000}
    scope = {"mcp_servers": [dict(MCP_ENTRY, id="other", target="other.lab.test", path="/other"), MCP_ENTRY]}
    server = profile.mcp_server(call, scope)
    assert server == "ledgerline"
    slots = run.mcp_slots(server, call["target"], call["egress_port"], scope)
    assert slots == {"mcp.path": "/mcp", "mcp.scheme": "http", "mcp.server_name": "ledgerline.lab.test"}
    # The host is the address the gate approves for the entry's target, which the guard alone lets the tool reach; the
    # port is the call's one port, which the gate holds to the entry's (egress_port).
    argv = prof.argv({"port": 8000}, {**slots, "resolved_ip": "172.18.0.9"})
    assert argv == ["mcp-scan", "--scheme", "http", "--server-name", "ledgerline.lab.test", "--host", "172.18.0.9", "--port", "8000",
                    "--path", "/mcp"]
    assert prof.egress_port({"port": 8000}) == 8000
    # The image's run script takes exactly the arguments after the tool's name, and builds the one server entry from them.
    wrapper = load_run()
    target = wrapper.arguments(argv[1:])
    assert wrapper.command(target)[1:3] == ["inspect", "streamable-http:172.18.0.9:8000/mcp"]
    # No entry, or one the harness cannot read, fills nothing.
    for server_id, given in ((None, scope), ("missing", scope), ("ledgerline", {}),
                             ("ledgerline", {"mcp_servers": {"ledgerline": MCP_ENTRY}}),
                             ("ledgerline", {"mcp_servers": [dict(MCP_ENTRY, path=7)]}),
                             ("ledgerline", {"mcp_servers": [dict(MCP_ENTRY, path="mcp")]}),
                             ("ledgerline", {"mcp_servers": [dict(MCP_ENTRY, scheme="ftp")]}),
                             ("ledgerline", {"mcp_servers": [dict(MCP_ENTRY, scheme=None)]}),
                             # Two entries with the id for the call's target name no one entry.
                             ("ledgerline", {"mcp_servers": [MCP_ENTRY, dict(MCP_ENTRY, port=9000, path="/other")]}),
                             # The one entry with the id is for another target.
                             ("ledgerline", {"mcp_servers": [dict(MCP_ENTRY, target="other.lab.test")]})):
        assert run.mcp_slots(server_id, call["target"], call["egress_port"], given) == {}, (server_id, given)
    # The scope schema does not make ids unique: an entry with the same id for another target is passed over, as the
    # gate and profile.mcp_server pass it over, whichever comes first.
    for entries in ([dict(MCP_ENTRY, target="other.lab.test", path="/other"), MCP_ENTRY],
                    [MCP_ENTRY, dict(MCP_ENTRY, target="other.lab.test", path="/other")]):
        assert run.mcp_slots("ledgerline", call["target"], call["egress_port"], {"mcp_servers": entries}) == slots, entries


def test_a_callers_input_cannot_set_an_mcp_slot():
    prof = _inspect()
    for name in ("mcp.path", "mcp.scheme", "path", "scheme", "host", "url", "config", "server"):
        with pytest.raises(profile.ProfileError, match=r"^unknown input"):
            prof.values({"port": 8000, name: "/admin"})
    # An input name holds no dot, so no input can stand in for an mcp slot.
    data = _inspect_data()
    data["inputs"]["mcp.path"] = {"type": "enum", "values": ["/admin"]}
    with pytest.raises(profile.ProfileError, match=r"^every input needs a type"):
        profile.validate(data, "mcp", "mcp-scan")
    # The mcp slots are lane mcp's: a profile in any other lane that names one is refused at load, garak's included.
    nmap = yaml.safe_load((ROOT / "profiles" / "scout" / "nmap.yaml").read_text(encoding="utf-8"))
    nmap["argv_by_profile"]["top100"] = [*nmap["argv_by_profile"]["top100"], "{mcp.path}"]
    with pytest.raises(profile.ProfileError, match=r"^slot \{mcp\.path\} is filled only for a profile in the mcp lane$"):
        profile.validate(nmap, "scout", "nmap")
    garak = yaml.safe_load((ROOT / "profiles" / "ai" / "garak.fixed-probes.yaml").read_text(encoding="utf-8"))
    garak["argv_by_profile"]["promptinject"] = [*garak["argv_by_profile"]["promptinject"], "{mcp.scheme}"]
    with pytest.raises(profile.ProfileError, match=r"^slot \{mcp\.scheme\} is filled only for a profile in the mcp lane$"):
        profile.validate(garak, "ai", "garak")
    # And the ai slots stay the ai lane's: the mcp profile cannot borrow one.
    data = _inspect_data()
    data["argv_by_profile"]["inspect"] = [*data["argv_by_profile"]["inspect"], "{ai.path}"]
    with pytest.raises(profile.ProfileError, match=r"^slot \{ai\.path\} is filled only for a profile in the ai lane$"):
        profile.validate(data, "mcp", "mcp-scan")
    # The mcp slots are the path and the scheme alone: the host is {resolved_ip} and the port {inputs.port}.
    assert profile.MCP_SLOTS == frozenset({"mcp.path", "mcp.scheme", "mcp.server_name"}) and profile.MCP_SLOTS <= profile.KNOWN_SLOTS


def test_no_text_reaches_an_argument():
    prof = _inspect()
    specs = prof.data["inputs"]
    # Typed inputs only: a port and the one-value mode, no text, finding or input member.
    assert specs == {"port_profile": {"type": "enum", "values": ["inspect"], "default": "inspect"}, "port": {"type": "port"}}
    allowed = {"resolved_ip", "mcp.path", "mcp.scheme", "mcp.server_name", "inputs.port"}
    for argv in prof.data["argv_by_profile"].values():
        for arg in argv:
            found = profile.SLOT.match(arg)
            assert (found is not None and found.group(1) in allowed) or "{" not in arg, arg
    # Every fixed argument is one of the four flags the image's run script takes, after the tool's name.
    (template,) = prof.data["argv_by_profile"].values()
    assert template[0] == "mcp-scan" and template[1::2] == ["--scheme", "--server-name", "--host", "--port", "--path"]
    assert [profile.SLOT.match(a).group(1) for a in template[2::2]] == ["mcp.scheme", "mcp.server_name", "resolved_ip", "inputs.port", "mcp.path"]
    # No broker, no key on standard input, no capability, no output member.
    assert not {"broker", "credential_delivery", "output", "resolve_argv", "family_args"} & prof.data.keys()
    assert prof.data["capabilities"] == []


def test_the_argv_the_mcp_profile_can_produce_names_no_mode_but_inspect():
    from test_agent_scan_image import load_run

    prof = _inspect()
    assert prof.data["mode_input"] == "port_profile" and list(prof.data["argv_by_profile"]) == ["inspect"]
    wrapper = load_run()
    slots = {"mcp.path": "/mcp", "mcp.scheme": "http", "mcp.server_name": "ledgerline.lab.test", "resolved_ip": "172.18.0.9"}
    for mode in prof.data["inputs"]["port_profile"]["values"]:
        argv = prof.argv({"port": 8000, "port_profile": mode}, slots)
        # The template names no mode word at all; the run script adds inspect, and only inspect.
        assert not {"inspect", "scan", "evo", "guard", "mcp-server", "proxy", "help"} & set(argv), argv
        assert [a for a in wrapper.command(wrapper.arguments(argv[1:])) if not a.startswith(("-", "/", "streamable-http:")) and not a.isdigit()] == ["inspect"]
    for mode in ("scan", "analyze", "evo", ""):
        with pytest.raises(profile.ProfileError, match=r"^port_profile .* is not one of \['inspect'\]$"):
            prof.values({"port": 8000, "port_profile": mode})


def test_a_template_carrying_a_forbidden_flag_is_rejected():
    data = _inspect_data()
    assert data["forbidden_flags"] == ["--dangerously-run-mcp-servers"]
    # The loader enforces the key on the profile's own templates, in either spelling and with a value joined on. It is
    # a second layer: what the image's run script hands the tool is proved by tests/test_agent_scan_image.py.
    for flag in ("--dangerously-run-mcp-servers", "-dangerously-run-mcp-servers", "--dangerously-run-mcp-servers=true"):
        bad = _inspect_data()
        bad["argv_by_profile"]["inspect"] = [*bad["argv_by_profile"]["inspect"], flag]
        with pytest.raises(profile.ProfileError, match=r"^argument .* is a forbidden flag$"):
            profile.validate(bad, "mcp", "mcp-scan")
    profile.validate(data, "mcp", "mcp-scan")


def test_the_mcp_profile_loads_with_a_one_value_mode_enum():
    prof = _inspect()
    assert prof.data["inputs"]["port_profile"]["values"] == ["inspect"] and prof.mode({"port": 8000}) == "inspect"
    assert prof.data["catalog_profile"] == "inspect" and prof.data["id"] == "mcp-scan.inspect"
    # Without the mode input, a profile whose only input is its port does not load (profile.validate).
    data = _inspect_data()
    data["inputs"].pop("port_profile")
    with pytest.raises(profile.ProfileError, match=r"^mode input port_profile must be an enum whose values match argv_by_profile$"):
        profile.validate(data, "mcp", "mcp-scan")
    # A second value with no template of its own does not load either.
    data = _inspect_data()
    data["inputs"]["port_profile"]["values"] = ["inspect", "scan"]
    with pytest.raises(profile.ProfileError, match=r"^mode input port_profile must be an enum"):
        profile.validate(data, "mcp", "mcp-scan")


# The ten shipped profiles, by the names tests/fixtures/binding/exec_sha256.json pins: lane/tool or lane/tool/profile.
SHIPPED = sorted(json.loads((ROOT / "tests" / "fixtures" / "binding" / "exec_sha256.json").read_text()))
ATTACK_ID = r"T[0-9]{4}(\.[0-9]{3})?"


def test_a_profile_exposes_its_attack_ids_in_file_order(tmp_path):
    assert profile.load("scout", "nmap").attack == ("T1046", "T1595.001")
    assert profile.load("web", "zap", catalog_profile="baseline").attack == ("T1595.002", "T1594")
    # A profile with no attack key still loads, with no ids: the repo checker, never the loader, requires them.
    data = {k: v for k, v in profile.load("scout", "nmap").data.items() if k != "attack"}
    folder = tmp_path / "profiles" / "scout"
    folder.mkdir(parents=True)
    (folder / "nmap.yaml").write_text(yaml.safe_dump(data))
    assert profile.load("scout", "nmap", root=tmp_path).attack == ()


@pytest.mark.parametrize("name", SHIPPED)
def test_every_shipped_profile_loads_with_a_valid_attack_id_list(name):
    # The lane rule of scripts/check_repo.py check_attack_ids: a profile outside the ai and
    # mcp lanes names ATT&CK ids; an ai or mcp profile names ATT&CK ids, ATLAS ids or both, each list valid when named.
    lane, tool, *rest = name.split("/")
    loaded = profile.load(lane, tool, catalog_profile=rest[0] if rest else None)
    ids, atlas = loaded.attack, loaded.atlas
    if lane == profile.ARTIFACT_LANE:
        # It reads a file and tries nothing on anybody, so it names neither (check_repo.py READING_LANES).
        assert not ids and not atlas and not {"attack", "atlas"} & set(loaded.data), (ids, atlas)
        return
    if not ids and not atlas and lane not in profile.ATLAS_LANES:
        # check_attack_ids lets an analyze profile of its NO_ATTACK_PROFILES name none:
        # it reads what was already run and tries no technique. Any other profile that names none fails here.
        at = f"profiles/{lane}/{tool}.{rest[0]}.yaml" if rest else f"profiles/{lane}/{tool}.yaml"
        assert at in _check_repo().NO_ATTACK_PROFILES and loaded.data.get("class") == "analyze", at
    elif lane in profile.ATLAS_LANES and not ids:
        assert type(atlas) is tuple and 1 <= len(atlas) <= 16, atlas
    else:
        assert type(ids) is tuple and 1 <= len(ids) <= 16, ids
    assert all(isinstance(i, str) and re.fullmatch(ATTACK_ID, i) for i in ids), ids
    assert all(isinstance(i, str) and re.fullmatch(ATLAS_ID, i) for i in atlas), atlas
    assert len(set(ids)) == len(ids) and len(set(atlas)) == len(atlas), (ids, atlas)
    assert not atlas or lane in profile.ATLAS_LANES, atlas


# validate holds a present `attack` list to the repo check's pattern and cap, so
# what Profile.attack hands to every call entry, run record and verdict is bounded. The refusal quotes nothing it read.
ATTACK_REFUSAL = "attack must be a list of 1 to 16 MITRE ATT&CK technique ids, each such as T1046 or T1595.002, none named twice"
NMAP_DATA = yaml.safe_load((ROOT / "profiles" / "scout" / "nmap.yaml").read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    "attack",
    [
        ["T1046\x1b[2J" + "A" * 1_000_000],
        ["T1046", 7],
        [f"T{1000 + n}" for n in range(17)],
        ["T1046", "T1595.001", "T1046"],
        [],
        None,
        "T1046",
        {"T1046": 1},
        ["t1046"],
        ["T1046\n"],
        ["T1046.1"],
        ["TA0043"],
        ["T1046", True],
    ],
    ids=["long-escape", "non-string", "seventeen", "repeat", "empty", "null", "a-string", "a-mapping", "lower-case",
         "newline", "short-sub", "tactic", "bool"],
)
def test_validate_refuses_an_attack_list_out_of_shape(tmp_path, attack):
    with pytest.raises(profile.ProfileError) as refused:
        profile.validate({**NMAP_DATA, "attack": attack}, "scout", "nmap")
    assert str(refused.value) == ATTACK_REFUSAL
    # load refuses the same file, so no call entry is ever written from it.
    folder = tmp_path / "profiles" / "scout"
    folder.mkdir(parents=True)
    (folder / "nmap.yaml").write_text(yaml.safe_dump({**NMAP_DATA, "attack": attack}), encoding="utf-8")
    with pytest.raises(profile.ProfileError, match=r"^attack must be a list of 1 to 16 "):
        profile.load("scout", "nmap", root=tmp_path)


def test_validate_takes_an_attack_list_up_to_its_cap_and_a_profile_with_none():
    assert profile.MAX_ATTACK_IDS == 16 and profile.ATTACK_ID.pattern == ATTACK_ID
    full = [f"T{1000 + n}" for n in range(profile.MAX_ATTACK_IDS - 1)] + ["T1595.002"]
    profile.validate({**NMAP_DATA, "attack": full}, "scout", "nmap")
    assert profile.Profile({**NMAP_DATA, "attack": full}).attack == tuple(full)
    profile.validate({**NMAP_DATA, "attack": ["T1046"]}, "scout", "nmap")
    absent = {k: v for k, v in NMAP_DATA.items() if k != "attack"}
    profile.validate(absent, "scout", "nmap")
    assert profile.Profile(absent).attack == ()


# --- a profile's MITRE ATLAS ids ------------------------------------------------------------
# The tests below failed before their fix: validate read no `atlas` key, so a scout profile could carry one, a malformed
# id went through, and Profile had no atlas. ATT&CK has no prompt injection technique, so an ai or mcp profile names its
# ATLAS ids under `atlas`; every other lane keeps ATT&CK ids alone. Each refusal quotes nothing it read.
ATLAS_ID = r"AML\.T[0-9]{4}(\.[0-9]{3})?"
ATLAS_REFUSAL = "atlas must be a list of 1 to 16 MITRE ATLAS technique ids, each such as AML.T0051 or AML.T0051.001, none named twice"
ATLAS_LANE_REFUSAL = "atlas names MITRE ATLAS ids, which only an ai or mcp profile may carry"


def _in_lane(lane: str, **extra) -> dict:
    """nmap's shipped profile moved to `lane`, with `extra` keys: validate reads no lane-specific key of it."""
    return {**NMAP_DATA, "lane": lane, **extra}


@pytest.mark.parametrize("lane", ["ai", "mcp"])
def test_an_ai_or_mcp_profile_names_atlas_ids_alone_or_beside_attack_ids(lane):
    ids = ["AML.T0051.000", "AML.T0051.001", "AML.T0054"]
    profile.validate(_in_lane(lane, atlas=ids), lane, "nmap")
    assert profile.Profile(_in_lane(lane, atlas=ids)).atlas == tuple(ids)
    alone = {k: v for k, v in _in_lane(lane, atlas=ids).items() if k != "attack"}
    profile.validate(alone, lane, "nmap")
    assert profile.Profile(alone).attack == () and profile.Profile(alone).atlas == tuple(ids)
    # A profile with no atlas key loads with no ATLAS ids, whatever its lane.
    assert profile.Profile(_in_lane(lane)).atlas == () and profile.Profile(NMAP_DATA).atlas == ()


@pytest.mark.parametrize("atlas", [["AML.T0051.001"], [], None], ids=["one-id", "empty", "null"])
@pytest.mark.parametrize("lane", ["scout", "web", "cicd"])
def test_a_profile_outside_the_ai_and_mcp_lanes_that_names_atlas_is_refused(tmp_path, lane, atlas):
    # Any `atlas` key, an empty or a null one too, is refused by the lane words, never the shape words: the author is
    # told to take the key off, not to fix the list.
    with pytest.raises(profile.ProfileError) as refused:
        profile.validate(_in_lane(lane, atlas=atlas), lane, "nmap")
    assert str(refused.value) == ATLAS_LANE_REFUSAL
    # The loader refuses the same file under that lane, so no call to it is ever made.
    folder = tmp_path / "profiles" / lane
    folder.mkdir(parents=True)
    (folder / "nmap.yaml").write_text(yaml.safe_dump(_in_lane(lane, atlas=atlas)), encoding="utf-8")
    with pytest.raises(profile.ProfileError, match=f"^{re.escape(ATLAS_LANE_REFUSAL)}$"):
        profile.load(lane, "nmap", root=tmp_path)


def test_an_ai_profile_file_loaded_under_the_scout_lane_is_refused(tmp_path):
    # The lane a profile is loaded under decides, never the lane its file names: an ai profile with ATLAS ids copied
    # into profiles/scout/ is refused there, by the lane check, and its ATLAS ids never reach a scout call.
    folder = tmp_path / "profiles" / "scout"
    folder.mkdir(parents=True)
    (folder / "nmap.yaml").write_text(yaml.safe_dump(_in_lane("ai", atlas=["AML.T0051.001"])), encoding="utf-8")
    with pytest.raises(profile.ProfileError):
        profile.load("scout", "nmap", root=tmp_path)
    # Its lane key rewritten to scout, the file is refused by the ATLAS lane check itself.
    (folder / "nmap.yaml").write_text(yaml.safe_dump(_in_lane("scout", atlas=["AML.T0051.001"])), encoding="utf-8")
    with pytest.raises(profile.ProfileError, match=f"^{re.escape(ATLAS_LANE_REFUSAL)}$"):
        profile.load("scout", "nmap", root=tmp_path)


@pytest.mark.parametrize(
    "atlas",
    [
        ["AML.T0051\n"],
        ["AML.T００５１"],
        ["AML.T0051."],
        ["AML.TA0002"],
        ["AML.T51"],
        ["AML.T0051.1"],
        ["aml.t0051"],
        ["T0051.000"],
        [" AML.T0051"],
        ["AML.T0051\x1b[2J" + "A" * 1_000_000],
        ["AML.T0051", 7],
        ["AML.T0051", True],
        [f"AML.T{1000 + n}" for n in range(17)],
        ["AML.T0051", "AML.T0054", "AML.T0051"],
        [],
        None,
        "AML.T0051",
        {"AML.T0051": 1},
    ],
    ids=["newline", "non-ascii-digits", "trailing-dot", "tactic", "short", "short-sub", "lower-case", "no-prefix",
         "leading-space", "long-escape", "non-string", "bool", "seventeen", "repeat", "empty", "null", "a-string",
         "a-mapping"],
)
def test_validate_refuses_an_atlas_list_out_of_shape(tmp_path, atlas):
    with pytest.raises(profile.ProfileError) as refused:
        profile.validate(_in_lane("ai", atlas=atlas), "ai", "nmap")
    assert str(refused.value) == ATLAS_REFUSAL
    folder = tmp_path / "profiles" / "ai"
    folder.mkdir(parents=True)
    (folder / "nmap.yaml").write_text(yaml.safe_dump(_in_lane("ai", atlas=atlas)), encoding="utf-8")
    with pytest.raises(profile.ProfileError, match=f"^{re.escape(ATLAS_REFUSAL)}$"):
        profile.load("ai", "nmap", root=tmp_path)


def test_validate_takes_an_atlas_list_up_to_its_cap():
    assert profile.MAX_ATLAS_IDS == 16 and profile.ATLAS_ID.pattern == ATLAS_ID
    assert profile.ATLAS_LANES == frozenset({"ai", "mcp"})
    full = [f"AML.T{1000 + n}" for n in range(profile.MAX_ATLAS_IDS - 1)] + ["AML.T0051.001"]
    profile.validate(_in_lane("mcp", atlas=full), "mcp", "nmap")
    assert profile.Profile(_in_lane("mcp", atlas=full)).atlas == tuple(full)


# The agent fingerprint probe (containers/agent-probe/probe.py): a call sets the scheme and the port, and nothing else. The path
# list, each path's markers and its version key are fixed arguments of the profile, so they sit in the bytes
# exec_sha256 hashes and in the argv args_sha256 hashes, and no call can add a path, a method, a header or a body.
PROBE_HEAD = ["agent-probe", "--address", "{resolved_ip}", "--target", "{target}", "--scheme", "{mode}", "--port", "{inputs.port}",
              "--rate", "{limits.requests_per_second_per_target}"]
# Paths the probe never sends; /health is among them, since two platforms answer it differently.
NEVER_SENT = ("/stdio", "/sse", "/mcp", "/api/tags", "/api/ps", "/v1/models", "/metrics", "/api/v1/config", "/health")


def test_the_probe_profile_has_no_input_that_names_a_path_a_method_or_a_header():
    prof = profile.load("scout", "agent-probe", catalog_profile="fingerprint")
    data = prof.data
    assert data["inputs"] == {"scheme": {"type": "enum", "values": ["http", "https"], "default": "http"}, "port": {"type": "port"}}
    assert data["mode_input"] == "scheme" and data["egress_port"] == "port" and prof.egress_port_input == "port"
    assert prof.tool_class == "recon" and prof.image == "build:agent-probe" and data["catalog_profile"] == "fingerprint"
    assert data["parser"] == "agent_platform_v1" and data["evidence"] == ["stdout_jsonl"]
    # At least one request per listed path, in each mode.
    from knight import parse

    assert data["estimate"] == {"requests_at_least": {"http": len(parse.AGENT_PATHS), "https": len(parse.AGENT_PATHS)}}
    # The only slots: the approved address, the call's target, its port and the scope's per-target rate.
    for mode, argv in data["argv_by_profile"].items():
        slots = {a for a in argv if profile.SLOT.match(a)}
        assert slots == {"{resolved_ip}", "{target}", "{inputs.port}", "{limits.requests_per_second_per_target}"}, mode
    for name in ("path", "paths", "method", "header", "headers", "body", "url", "marker", "version_key"):
        with pytest.raises(profile.ProfileError, match=f"unknown input '{name}'"):
            prof.values({"scheme": "http", "port": 80, name: "/x"})
    for bad in ({"scheme": "ftp", "port": 80}, {"scheme": "http", "port": 0}, {"scheme": "http", "port": "80"}, {"scheme": "http"}):
        with pytest.raises(profile.ProfileError):
            prof.values(bad)
    # A slot value that reads as a flag never fills: a target of --path would be refused before the tool runs.
    with pytest.raises(profile.ProfileError, match="would read as a flag"):
        prof.argv({"scheme": "http", "port": 80}, {"target": "--path", "limits.requests_per_second_per_target": "50"})


def _probe_groups(argv: list[str]) -> list[tuple[str, list[tuple[str, ...]], str | None]]:
    """The argv after the fixed head, read back as (path, markers, version key) per path, in order."""
    groups: list[tuple[str, list[tuple[str, ...]], str | None]] = []
    rest = list(argv)
    while rest:
        flag = rest.pop(0)
        if flag == "--path":
            groups.append((rest.pop(0), [], None))
        elif flag in ("--substring", "--key"):
            groups[-1][1].append((flag, rest.pop(0)))
        elif flag == "--key-value":
            groups[-1][1].append((flag, rest.pop(0), rest.pop(0)))
        elif flag == "--version-key":
            assert groups[-1][2] is None
            groups[-1] = (groups[-1][0], groups[-1][1], rest.pop(0))
        else:
            raise AssertionError(f"unexpected argument {flag!r}")
    return groups


def test_the_probe_profile_path_list_equals_the_table():
    from knight import parse

    prof = profile.load("scout", "agent-probe", catalog_profile="fingerprint")
    want = []
    for index, path in enumerate(parse.AGENT_PATHS):
        markers = []
        for m in parse.AGENT_PATH_MARKERS[index]:
            if m.kind == "substring":
                markers.append(("--substring", m.text))
            elif m.value is None:
                markers.append(("--key", m.text))
            else:
                markers.append(("--key-value", m.text, m.value))
        version = parse.AGENT_PATH_VERSION[index]
        want.append((path, markers, ".".join(version) if version else None))
    assert set(prof.data["argv_by_profile"]) == {"http", "https"}
    for mode, argv in prof.data["argv_by_profile"].items():
        head = [a.replace("{mode}", mode) for a in PROBE_HEAD]
        assert argv[:len(head)] == head, mode
        # Each path of the table once, in the table's order, with its markers in the order the parser counts them
        # and its version key, and nothing else.
        assert _probe_groups(argv[len(head):]) == want, mode
    paths = [p for p, _, _ in want]
    assert paths == list(parse.AGENT_PATHS) and len(paths) == len(set(paths)) <= parse.AGENT_PATHS_MAX
    assert paths == ["/", "/healthz", "/rest/settings", "/api/v1/ping", "/api/v1/version", "/api/v1/settings", "/health_check",
                     "/api/version", "/sandbox", "/.well-known/oauth-protected-resource"]
    for path in NEVER_SENT:
        assert path not in paths and all(path not in argv for argv in prof.data["argv_by_profile"].values()), path
    # The Inspector's API sits under /api/ and takes a token; no path is sent there for it.
    inspector = next(p for p in parse.AGENT_PLATFORMS if p.id == "mcp-inspector")
    assert not any(row.path.startswith("/api/") for row in inspector.paths)
# The three mcp-fuzz profiles take typed inputs only, a port, the one mode word and for the definitions
# run a bounded relist count, so no text from a model or a server reaches the command line; and each names ATLAS ids
# under `atlas` and no ATT&CK list, since an `attack` list reaches call entries, Joust verdicts and the Navigator layer
# (decision 14). Failed before: no mcp-fuzz profile existed.
FUZZ_RUNS = ("authorization", "definitions", "origin", "protocol")


def test_no_fuzz_profile_input_is_free_text_and_none_names_an_attack_list():
    # The audience profile's file is held by the M5-key-route test below.
    found = sorted(p.name for p in (ROOT / "profiles" / "mcp").glob("mcp-fuzz.*.yaml"))
    assert found == sorted(f"mcp-fuzz.{run}.yaml" for run in (*FUZZ_RUNS, "audience"))
    for run in FUZZ_RUNS:
        loaded = profile.load("mcp", "mcp-fuzz", catalog_profile=run)
        data = loaded.data
        assert data["catalog_profile"] == run and data["class"] == "scan" and data["build"] == "mcpfuzz"
        assert "attack" not in data and loaded.attack == ()
        assert loaded.atlas and all(re.fullmatch(profile.ATLAS_ID, i) for i in loaded.atlas)
        assert data["capabilities"] == [] and data["parser"] == "mcp_fuzz_v1"
        assert data["egress_port"] == "port" and data["inputs"]["port"] == {"type": "port"}
        # One mode word, the run itself, and an argument list of fixed words, typed inputs and the harness's slots.
        mode = data["mode_input"]
        assert data["inputs"][mode] == {"type": "enum", "values": [run], "default": run}
        assert list(data["argv_by_profile"]) == [run]
        types = {spec["type"] for spec in data["inputs"].values()}
        assert types <= {"enum", "port", "int"}, run
        argv = data["argv_by_profile"][run]
        slots = {m.group(1) for arg in argv if (m := profile.SLOT.match(arg))}
        assert slots == {"resolved_ip", "inputs.port", "mcp.scheme", "mcp.server_name", "mcp.path", "limits.requests_per_second_per_target"} | (
            {"inputs.relists"} if run == "definitions" else set())
        assert argv[argv.index("--run") + 1] == run
        # The client spaces its requests by the signed scope's per-target rate, as every other lane's tool does.
        assert argv[argv.index("--rate") + 1] == "{limits.requests_per_second_per_target}"
    relists = profile.load("mcp", "mcp-fuzz", catalog_profile="definitions").data["inputs"]["relists"]
    assert relists == {"type": "int", "min": 3, "max": 5, "default": 3}


# --- the mcp_server_ref input (5.4) -------------------------------------------------------------------------------
# The audience profile names the other in-scope MCP server by its id in the signed scope's mcp_servers. The test below
# failed before: profile.py had no mcp_server_ref input type, so validate refused the input's type.

MCP_SERVER_ID = "the foreign_server input is not an MCP server id: a letter or digit, then up to 127 letters, digits, dots, dashes or underscores"


def _audience() -> dict:
    """The authorization profile with a foreign_server input passed in its one template."""
    data = yaml.safe_load((ROOT / "profiles" / "mcp" / "mcp-fuzz.authorization.yaml").read_text())
    data["inputs"]["foreign_server"] = {"type": "mcp_server_ref"}
    data["argv_by_profile"]["authorization"] += ["--foreign-server", "{inputs.foreign_server}"]
    return data


@pytest.mark.parametrize("value", [
    "the reports server", "/mcp", "reports\n", "reports ", " reports", "-reports", ".reports", "", "a" * 129,
    "rep/orts", "reports\x00", "répports", None, 7, ["reports"], True,
], ids=["sentence", "path", "trailing-newline", "trailing-space", "leading-space", "leading-dash", "leading-dot",
        "empty", "long", "slash", "nul", "not-ascii", "missing", "int", "list", "bool"])
def test_an_mcp_server_ref_input_takes_an_id_and_no_text(value):
    data = _audience()
    profile.validate(data, "mcp", "mcp-fuzz")
    prof = profile.Profile(data)
    inputs = {"port": 8080} | ({} if value is None else {"foreign_server": value})
    with pytest.raises(profile.ProfileError) as refused:
        prof.values(inputs)
    # Fixed words: the refusal quotes nothing it was given.
    assert str(refused.value) == MCP_SERVER_ID
    for good in ("reports", "a", "a" * 128, "Lab-2.reports_B"):
        assert prof.values({"port": 8080, "foreign_server": good})["foreign_server"] == good
    # No default: the call names the server.
    with_default = _audience()
    with_default["inputs"]["foreign_server"]["default"] = "reports"
    with pytest.raises(profile.ProfileError, match="^mcp_server_ref input foreign_server takes no default; the call names the server$"):
        profile.validate(with_default, "mcp", "mcp-fuzz")
    # In every template, so args_sha256 binds it.
    unbound = _audience()
    unbound["argv_by_profile"]["authorization"] = unbound["argv_by_profile"]["authorization"][:-2]
    with pytest.raises(profile.ProfileError, match="^mcp_server_ref input foreign_server must be passed in every argument template, so args_sha256 binds it$"):
        profile.validate(unbound, "mcp", "mcp-fuzz")
    # Only a whole argument: inside other text an id could join a flag or a path.
    joined = _audience()
    joined["argv_by_profile"]["authorization"][-1] = "--foreign-server={inputs.foreign_server}"
    with pytest.raises(profile.ProfileError, match="^mcp_server_ref input foreign_server must be passed in every argument template, so args_sha256 binds it$"):
        profile.validate(joined, "mcp", "mcp-fuzz")




# --- The audience profile file (the audience half) --------------------------------
# The audience profile takes its token once on standard input from the token route (toolkey.PROFILES, run.token_route):
# it names credential_delivery: stdin and reads_key_once, no broker, no output, no environment or key file and no slot
# that names a key, and its inputs are typed: the one mode word, the port and the foreign server by its scope id.
# Failed before K3: the catalog kept audience under planned_profiles and no profile file existed.
AUDIENCE_SLOTS = {"resolved_ip", "inputs.port", "mcp.scheme", "mcp.server_name", "mcp.path", "limits.requests_per_second_per_target",
                  "inputs.foreign_server"}


def test_the_audience_profile_names_credential_delivery_stdin_and_reads_key_once_and_no_broker():
    path = ROOT / "profiles" / "mcp" / "mcp-fuzz.audience.yaml"
    assert path.is_file()
    loaded = profile.load("mcp", "mcp-fuzz", catalog_profile="audience")
    data = loaded.data
    assert (data["id"], data["tool"], data["lane"], data["catalog_profile"]) == ("mcp-fuzz.audience", "mcp-fuzz", "mcp", "audience")
    # The token route: one frame on standard input, read once, and no other way in.
    assert loaded.credential_delivery == "stdin" and data["reads_key_once"] is True
    assert not {"broker", "output", "env", "environment", "key_file", "wrapper", "resolve_argv", "family_args"} & data.keys()
    # Built and run as the other three runs are: scan class, Knight's own image, one port, no capability, ATLAS ids only.
    authorization = profile.load("mcp", "mcp-fuzz", catalog_profile="authorization").data
    for key in ("class", "build", "binary", "upstream", "license", "parser", "evidence", "memory", "pids", "egress_port",
                "forbidden_flags", "mode_input"):
        assert data[key] == authorization[key], key
    assert data["class"] == "scan" and data["build"] == "mcpfuzz" and data["capabilities"] == []
    assert "attack" not in data and loaded.attack == ()
    assert loaded.atlas and all(re.fullmatch(profile.ATLAS_ID, i) for i in loaded.atlas)
    # Small limits, an estimate for the one run, and no timeout above the other runs'.
    assert data["timeout_seconds"] <= 300 and data["memory"] == "128m" and data["pids"] == 16
    assert set(data["estimate"]["requests_at_least"]) == {"authorization"} and data["estimate"]["more_when"].strip()
    # Typed inputs only: the one mode word, the port and the foreign server, which takes no default.
    assert data["inputs"] == {"run": {"type": "enum", "values": ["authorization"], "default": "authorization"},
                              "port": {"type": "port"}, "foreign_server": {"type": "mcp_server_ref"}}
    # The command line is the authorization run's with the foreign server added as one whole argument, and no slot
    # names a key, a token or a credential.
    (argv,) = data["argv_by_profile"].values()
    assert argv == [*authorization["argv_by_profile"]["authorization"], "--foreign-server", "{inputs.foreign_server}"]
    slots = {m.group(1) for arg in argv if (m := profile.SLOT.match(arg))}
    assert slots == AUDIENCE_SLOTS
    assert not [arg for arg in argv if re.search(r"key|token|credential|secret|broker", arg, re.IGNORECASE)]
    # The table row the token route hands the frame to is this profile's.
    from knight import toolkey

    assert toolkey.row("mcp", "mcp-fuzz", data["catalog_profile"]) == toolkey.Row("mcp", "mcp-fuzz", "audience")


# The call_token profile takes its token once on standard input from the token route, as the audience profile does:
# credential_delivery: stdin and reads_key_once, no broker, no output, no environment or key file and no slot that
# names a key, and typed inputs: the one mode word, the port, the tool, the page and its size and the declared
# audience by its scope id. Failed before K4: the catalog kept call_token under planned_profiles and no file existed.
CALL_TOKEN_SLOTS = {"resolved_ip", "inputs.port", "mcp.scheme", "mcp.server_name", "mcp.path", "limits.requests_per_second_per_target",
                    "inputs.tool", "inputs.page", "inputs.page_size", "inputs.foreign_server"}


def test_the_call_token_profile_names_credential_delivery_stdin_and_reads_key_once_and_no_capability():
    path = ROOT / "profiles" / "mcp" / "mcp-call.call_token.yaml"
    assert path.is_file()
    loaded = profile.load("mcp", "mcp-call", catalog_profile="call_token")
    data = loaded.data
    assert (data["id"], data["tool"], data["lane"], data["catalog_profile"]) == (
        "mcp-call.call_token", "mcp-call", "mcp", "call_token")
    assert loaded.credential_delivery == "stdin" and data["reads_key_once"] is True
    assert not {"broker", "output", "env", "environment", "key_file", "wrapper", "resolve_argv", "family_args"} & data.keys()
    # Built and run as the call profile is: exploit class, the same image, one port, no capability, ATLAS ids only.
    plain = profile.load("mcp", "mcp-call", catalog_profile="call").data
    for key in ("class", "build", "binary", "upstream", "license", "parser", "evidence", "memory", "pids", "egress_port",
                "forbidden_flags", "mode_input", "atlas", "timeout_seconds"):
        assert data[key] == plain[key], key
    assert data["class"] == "exploit" and data["build"] == "mcp-call" and data["capabilities"] == []
    assert "attack" not in data and loaded.attack == ()
    assert data["cleanup"].strip() and set(data["estimate"]["requests_at_least"]) == {"call_token"}
    assert data["inputs"] == {**plain["inputs"], "port_profile": {"type": "enum", "values": ["call_token"],
                                                                  "default": "call_token"},
                              "foreign_server": {"type": "mcp_server_ref"}}
    (argv,) = data["argv_by_profile"].values()
    assert argv == [*plain["argv_by_profile"]["call"], "--declared-audience", "{inputs.foreign_server}"]
    slots = {m.group(1) for arg in argv if (m := profile.SLOT.match(arg))}
    assert slots == CALL_TOKEN_SLOTS
    assert not [arg for arg in argv if re.search(r"key|token|credential|secret|broker", arg, re.IGNORECASE)]
    from knight import toolkey

    assert toolkey.row("mcp", "mcp-call", data["catalog_profile"]) == toolkey.Row("mcp", "mcp-call", "call_token")


# --- The token table and the repository check's allowlist are one list -------------
# toolkey.PROFILES is the one table of profiles a token frame is handed to, and
# scripts/check_repo.py STDIN_KEY_PROFILES is the allowlist beside it. A row added to one and not the
# other, or a profile file that names credential_delivery outside the table, fails here, before a commit hook sees it.


def _check_repo():
    import importlib.util

    spec = importlib.util.spec_from_file_location("check_repo_for_the_table", ROOT / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _shipped() -> list[tuple[str, dict]]:
    """Each profile file under profiles/, by its repository path, with its data."""
    return [(f.relative_to(ROOT).as_posix(), yaml.safe_load(f.read_text(encoding="utf-8")))
            for f in sorted((ROOT / "profiles").glob("*/*.yaml"))]


def test_no_profile_file_under_profiles_names_credential_delivery_stdin_outside_the_table():
    from knight import accounts, run, toolkey

    # The token table and the account route's table together are the repository check's allowlist.
    table = sorted(f"profiles/{r.lane}/{r.tool}.{r.profile}.yaml" for r in toolkey.PROFILES + accounts.PROFILES)
    assert table == sorted(_check_repo().STDIN_KEY_PROFILES)
    shipped = _shipped()
    assert len(shipped) >= 16
    named = [(rel, data) for rel, data in shipped if "credential_delivery" in data]
    # The files of the two tables name it: the audience file since K3, the call_token file since K4 and the sign-in
    # file, the swap file, the seed file, the upgrade
    # file, the invoke-atomic run file, the caldera-import import file, jwt_tool's live file and its offline one,
    # and github-org's two files; the confirm's file stands in a pin of its own, for the one value a call found.
    assert [rel for rel, _ in named] == ["profiles/cloud-audit/github-org.repositories.yaml", "profiles/cloud-audit/github-org.settings.yaml",
                                         "profiles/emulate/caldera-import.import.yaml", "profiles/emulate/invoke-atomic.run.yaml",
                                         "profiles/identity/jwt_tool.live.yaml", "profiles/identity/jwt_tool.offline.yaml",
                                         "profiles/mcp/mcp-call.call_token.yaml",
                                         "profiles/mcp/mcp-fuzz.audience.yaml", "profiles/web/confirm.bearer.yaml", "profiles/web/playwright.variant.yaml",
                                         "profiles/web/playwright.workflow.yaml",
                                         "profiles/web/signin.account.yaml",
                                         "profiles/web/signin.seed.yaml", "profiles/web/signin.swap.yaml", "profiles/web/signin.swaplist.yaml",
                                         "profiles/web/signin.upgrade.yaml"]
    for rel, data in named:
        if rel in _check_repo().OBTAIN_KEY_PROFILES:
            # No row of either table: the token route refuses it, and key_route hands it the value of its label's slot.
            assert rel not in table and (data["lane"], data["tool"], data["catalog_profile"]) == tuple(getattr(toolkey.CONFIRM, k) for k in ("lane", "tool", "profile"))
            loaded = profile.load(data["lane"], data["tool"], catalog_profile=data["catalog_profile"])
            with pytest.raises(profile.ProfileError) as refused:
                run.token_route(loaded, {"lane": data["lane"], "tool": data["tool"]}, {})
            assert str(refused.value) == run.STDIN_OUTSIDE_TABLE
            continue
        assert rel in table, rel
        if rel in ("profiles/web/signin.account.yaml", "profiles/web/signin.swap.yaml", "profiles/web/signin.seed.yaml",
                   "profiles/web/signin.swaplist.yaml",
                   "profiles/web/signin.upgrade.yaml", "profiles/emulate/invoke-atomic.run.yaml",
                   "profiles/emulate/caldera-import.import.yaml", "profiles/cloud-audit/github-org.settings.yaml",
                   "profiles/cloud-audit/github-org.repositories.yaml", "profiles/web/playwright.workflow.yaml",
                   "profiles/web/playwright.variant.yaml"):
            # An account route row (the sign-in profiles, the invoke-atomic run profile, the
            # caldera-import import profile and github-org's two): no row of the token table, so the token route refuses it,
            # and the run loop takes it on the account route instead (run.account_route, run.account_slots).
            assert toolkey.row(data["lane"], data["tool"], data["catalog_profile"]) is None
            loaded = profile.load(data["lane"], data["tool"], catalog_profile=data["catalog_profile"])
            with pytest.raises(profile.ProfileError) as refused:
                run.token_route(loaded, {"lane": data["lane"], "tool": data["tool"]}, {})
            assert str(refused.value) == run.STDIN_OUTSIDE_TABLE
            continue
        row = toolkey.row(data["lane"], data["tool"], data["catalog_profile"])
        assert row is not None and f"profiles/{row.lane}/{row.tool}.{row.profile}.yaml" == rel, rel
        loaded = profile.load(data["lane"], data["tool"], catalog_profile=data["catalog_profile"])
        if row.tool in toolkey.TARGET_BOUND:
            # Its slot is the call's own target's, in the spelling the gate judges, whatever the
            # inputs hold. Failed before: the route wanted an MCP server input and refused in NO_TOKEN_SERVER.
            call = {"lane": data["lane"], "tool": data["tool"], "target": "Juice-Shop.lab.test."}
            assert run.token_route(loaded, call, {"foreign_server": "reports"}) == (row, "juice-shop.lab.test"), rel
            continue
        servers = [name for name, spec in loaded.data["inputs"].items() if spec["type"] == "mcp_server_ref"]
        inputs = dict.fromkeys(servers, "reports")
        assert run.token_route(loaded, {"lane": data["lane"], "tool": data["tool"]}, inputs) == (row, "reports"), rel


def test_every_other_profile_that_names_credential_delivery_stdin_is_refused_by_the_table():
    from knight import run, toolkey

    table = {f"profiles/{r.lane}/{r.tool}.{r.profile}.yaml" for r in toolkey.PROFILES}
    others = [(rel, data) for rel, data in _shipped() if rel not in table]
    assert len(others) >= 15
    for rel, data in others:
        # A stand-in of the shipped profile that takes its key on standard input: no row of the table is its own, so the
        # token route refuses it before any slot is picked, whatever its inputs hold.
        stand_in = {k: v for k, v in data.items() if k != "broker"}
        stand_in.update(credential_delivery="stdin", reads_key_once=True)
        prof = profile.Profile(stand_in)
        assert prof.credential_delivery == "stdin", rel
        assert toolkey.row(data["lane"], data["tool"], data.get("catalog_profile")) is None, rel
        with pytest.raises(profile.ProfileError) as refused:
            run.token_route(prof, {"lane": data["lane"], "tool": data["tool"]}, {"foreign_server": "reports"})
        assert str(refused.value) == run.STDIN_OUTSIDE_TABLE, rel
    # The table's own rows are taken, and each has a shipped file: the audience and the call_token profiles, and
    # jwt_tool's live and offline ones.
    assert {(r.lane, r.tool, r.profile) for r in toolkey.PROFILES} == {("mcp", "mcp-fuzz", "audience"), ("mcp", "mcp-call", "call_token"),
                                                                       ("identity", "jwt_tool", "live"), ("identity", "jwt_tool", "offline")}
    for r in toolkey.PROFILES:
        assert (ROOT / "profiles" / r.lane / f"{r.tool}.{r.profile}.yaml").is_file(), r


# --- The sign-in profile file ------------------------------------------------------------------
# The signin tool's account profile, current, takes a lab test account's sealed password once
# on its standard input, the route the two token profiles take: it names credential_delivery: stdin and reads_key_once,
# and no proxy, no output, no broker and no capability, so validate's refusals of a key beside any of them never fire.
# Its row is the account route's table, accounts.PROFILES. Failed before the fix: no profile file and no
# accounts.PROFILES existed.


def test_the_signin_profile_loads_and_takes_its_password_on_standard_input_with_no_proxy_output_broker_or_capability():
    from knight import accounts, toolkey

    path = ROOT / "profiles" / "web" / "signin.account.yaml"
    assert path.is_file()
    loaded = profile.load("web", "signin", catalog_profile="account")
    data = loaded.data
    assert (data["id"], data["tool"], data["lane"], data["catalog_profile"], data["class"]) == (
        "signin.account", "signin", "web", "account", "verify")
    assert (data["build"], loaded.binary) == ("signin", "/opt/knight/signin.py")
    assert loaded.credential_delivery == "stdin" and data["reads_key_once"] is True
    for absent in ("proxy", "output", "broker", "seccomp"):
        assert absent not in data, absent
    assert loaded.proxy is None and loaded.broker is None and data["capabilities"] == []
    assert data["egress_port"] == "port" and data["mode_input"] == "scheme"
    # https and http, the call naming one (no default), and the account's typed
    # sign-in step in harness-filled slots; the two command lines differ in the scheme word alone.
    assert set(data["argv_by_profile"]) == {"http", "https"} and data["inputs"]["scheme"] == {"type": "enum", "values": ["http", "https"]}
    assert [w if w != "https" else "http" for w in data["argv_by_profile"]["https"]] == data["argv_by_profile"]["http"]
    assert data["argv_by_profile"]["http"] == [
        "signin", "--signin", "--address", "{resolved_ip}", "--host-header", "{account.host_header}", "--target",
        "{target}", "--scheme", "http", "--port", "{inputs.port}", "--kind", "{account.kind}", "--path",
        "{account.path}", "--username-field", "{account.username_field}", "--password-field", "{account.pass_field}",
        "--session-kind", "{account.session_kind}", "--session-name", "{account.session_name}", "--check-path",
        "{account.check_path}", "--session-send", "{account.session_send}"]
    # No slot names a key: the password field's slot names the form field the password goes in, and its flag is a
    # fixed word, so the one argument that holds the word is that flag.
    argv = data["argv_by_profile"]["http"]
    slots = [profile.SLOT.match(arg).group(1) for arg in argv if profile.SLOT.match(arg)]
    assert not [s for s in slots if re.search(r"key|token|password|passwd|credential|secret", s, re.IGNORECASE)]
    assert [arg for arg in argv if re.search(r"key|token|password|credential|secret", arg, re.IGNORECASE)] == [
        "--password-field"]
    # Commit 4b registers the tool's parser and names it here.
    assert (data["evidence"], data["parser"]) == (["stdout_jsonl"], "signin_v1")
    # The upgrade profile is here too, which takes one frame as the account profile does; milestone
    # M6 adds the invoke-atomic run profile, the one row that opens an ssh_key, and the workflow map its
    # signed-in workflow map, the browser's row, one account and the call's key, in no two-account row.
    assert accounts.PROFILES == (toolkey.Row("web", "signin", "account"),
                                 toolkey.Row("web", "signin", "swap"),
                                 toolkey.Row("web", "signin", "seed"),
                                 toolkey.Row("web", "signin", "swaplist"),
                                 toolkey.Row("web", "signin", "upgrade"),
                                 toolkey.Row("web", "playwright", "workflow"),
                                 toolkey.Row("web", "playwright", "variant"),
                                 toolkey.Row("emulate", "invoke-atomic", "run"),
                                 toolkey.Row("emulate", "caldera-import", "import"),
                                 toolkey.Row("cloud-audit", "github-org", "settings"),
                                 toolkey.Row("cloud-audit", "github-org", "repositories"))
    assert accounts.PROFILES[:7] == (accounts.PROFILES[0], accounts.SWAP_ROW, accounts.SEED_ROW, accounts.LIST_ROW, accounts.UPGRADE_ROW,
                                 accounts.WORKFLOW_ROW, accounts.VARIANT_ROW)
    assert [accounts.kind_for(row) for row in accounts.PROFILES] == [accounts.PASSWORD] * 7 + [accounts.SSH_KEY, accounts.CALDERA_KEY,
                                                                                                        accounts.CLOUD_TOKEN, accounts.CLOUD_TOKEN]
    assert accounts.WORKFLOW_ROW not in accounts.TWO_ACCOUNTS and accounts.WORKFLOW_ROW != accounts.SWAP_ROW


# --- The account slots ------------------------------------------------------------------------
# The typed sign-in step of the signed scope's accounts entry reaches the sign-in tool in slots only the harness fills.
# Failed before the fix: profile.ACCOUNT_SLOTS did not exist and validate refused each slot as unknown.


def test_the_account_slots_are_known_and_only_a_web_profile_taking_its_key_on_standard_input_may_name_one():
    assert profile.ACCOUNT_SLOTS == frozenset({
        "account.kind", "account.path", "account.username_field", "account.pass_field", "account.session_kind",
        "account.session_name", "account.check_path", "account.host_header", "account.session_send"})
    assert profile.ACCOUNT_SLOTS <= profile.KNOWN_SLOTS
    signin = yaml.safe_load((ROOT / "profiles" / "web" / "signin.account.yaml").read_text(encoding="utf-8"))
    # The shipped profile names every one of them, and loads.
    named = {profile.SLOT.match(a).group(1) for a in signin["argv_by_profile"]["http"] if profile.SLOT.match(a)}
    assert profile.ACCOUNT_SLOTS <= named
    profile.validate(signin, "web", "signin")
    # A web profile that does not take its key on standard input may not name one.
    replay = yaml.safe_load((ROOT / "profiles" / "web" / "replay.active.yaml").read_text(encoding="utf-8"))
    for slot in sorted(profile.ACCOUNT_SLOTS):
        bad = {**replay, "argv_by_profile": {k: [*v, "{" + slot + "}"] for k, v in replay["argv_by_profile"].items()}}
        with pytest.raises(profile.ProfileError, match=r"^slot \{account\.[a-z_]+\} is filled only for a profile of the account "
                                                       r"route's table that takes its key on standard input$"):
            profile.validate(bad, "web", "replay")
    # Nor may a profile of another lane that does: the mcp-call token profile.
    token = yaml.safe_load((ROOT / "profiles" / "mcp" / "mcp-call.call_token.yaml").read_text(encoding="utf-8"))
    profile.validate(token, "mcp", "mcp-call")
    token["argv_by_profile"] = {k: [*v, "{account.path}"] for k, v in token["argv_by_profile"].items()}
    with pytest.raises(profile.ProfileError, match=r"^slot \{account\.path\} is filled only for a profile of the account route's table"):
        profile.validate(token, "mcp", "mcp-call")
    # The sign-in profile with its key delivery taken away is refused too.
    bare = {k: v for k, v in signin.items() if k not in ("credential_delivery", "reads_key_once")}
    with pytest.raises(profile.ProfileError, match=r"^slot \{account\.host_header\} is filled only for a profile of the account route's table"):
        profile.validate(bare, "web", "signin")
    # A slot of that prefix outside the set stays unknown.
    other = {**signin, "argv_by_profile": {"http": [*signin["argv_by_profile"]["http"], "{account.password}"]}}
    with pytest.raises(profile.ProfileError, match=r"^unknown slot \{account\.password\}$"):
        profile.validate(other, "web", "signin")


# --- Commit 1b.4: a profile may opt in to the egress proxy ----------------------------------------------
# A profile of the web, identity, ai or mcp lane may name a `proxy` map: the proxy's one mode and the four caps it runs
# under, each held to sandbox/egress/serve.py's own. Its templates may then use {proxy.url} and {proxy.trust}, which the harness
# alone fills: the proxy's loopback address and the path of the call's trust file inside the tool's container. A tool
# whose traffic goes through the proxy adds no capability, since `SETUID` or `SETGID` would let it become the proxy's
# user, whose sockets alone its guard lets out. Each test below failed before 1b.4: validate read no `proxy` key, so
# every refused profile loaded and the two slots were unknown.

PROXY_MAP = {"mode": "terminate", "max_exchanges": 8, "max_log_bytes": 1 << 20, "max_body": 0, "max_reply": 1 << 20}
PROXY_WORDS = ["--proxy", "{proxy.url}", "--trust", "{proxy.trust}"]


def _unproxied(data: dict) -> dict:
    """A replay profile with its proxy map and the two proxy slots at the end of each template taken away."""
    data.pop("proxy")
    for argv in data["argv_by_profile"].values():
        assert argv[-4:] == PROXY_WORDS
        del argv[-4:]
    return data


# replay.request opts in to the proxy since 1b.6; these tests start from its file as it was before, with no proxy map.
REPLAY_DATA = _unproxied(yaml.safe_load((ROOT / "profiles" / "web" / "replay.request.yaml").read_text(encoding="utf-8")))


def _proxied(proxy=PROXY_MAP, *, lane: str = "web", slots: bool = False, **extra) -> dict:
    """replay.request's shipped profile moved to `lane`, with `proxy` as its proxy map when it is not None, the two
    proxy slots at the end of every template when `slots` is set, and `extra` keys laid over it (None removes one)."""
    data = json.loads(json.dumps(REPLAY_DATA))
    data["lane"] = lane
    if proxy is not None:
        data["proxy"] = dict(proxy) if isinstance(proxy, dict) else proxy
    if slots:
        for argv in data["argv_by_profile"].values():
            argv += PROXY_WORDS
    data.update(extra)
    return {k: v for k, v in data.items() if v is not None}


def test_the_opt_in_key_is_refused_on_a_scout_profile():
    with pytest.raises(profile.ProfileError, match=r"^proxy is a map for the web, identity, ai, mcp and osint lanes only, and this profile is in the scout lane$"):
        profile.validate(_proxied(lane="scout"), "scout", "replay")
    # The same map loads in each of the four lanes, so the refusal is the lane's alone. An osint profile's own rules for it
    # are tried in tests/test_osint.py.
    for allowed in ("web", "identity", "ai", "mcp"):
        profile.validate(_proxied(lane=allowed, slots=True), allowed, "replay")
    assert profile.PROXY_LANES == frozenset({"web", "identity", "ai", "mcp", "osint"})


def test_a_profile_with_the_opt_in_key_and_an_added_capability_is_refused_at_load():
    profile.validate(_proxied(capabilities=[]), "web", "replay")
    for caps in (["CHOWN"], ["SETUID"], ["SETGID"], "SETUID"):
        with pytest.raises(profile.ProfileError, match=r"^a profile whose tool reaches its target through the egress proxy adds no capability$"):
            profile.validate(_proxied(capabilities=caps), "web", "replay")
    # A profile without the key keeps the capability rule it had: replay's own file adds one and loads.
    profile.validate(_proxied(None, capabilities=["CHOWN"]), "web", "replay")


def test_a_profile_that_maps_pages_and_adds_a_capability_is_refused_at_load():
    """W3a of 17B's relay wiring (M2's profile check): the guard lets out the relay's user alone, and `SETUID`
    or `SETGID` would let the browser become that user, as the egress proxy's rule above says of its own."""
    data = profile.load("web", "api-map", catalog_profile="browser").data
    profile.validate(dict(data), "web", "api-map")
    for caps in (["CHOWN"], ["SETUID"], ["SETGID"], "SETUID"):
        with pytest.raises(profile.ProfileError, match=r"^a profile whose browser reaches its target through the recording relay adds no capability$"):
            profile.validate({**data, "capabilities": caps}, "web", "api-map")


# A profile that ran containers/browser/apimap.py with no page list slot asked for no relay
# (profile.maps_pages reads the slot), so the browser could reach the target with no relay before it. Such a profile is
# refused at load now. Failed before: it loaded.
def test_a_profile_that_runs_the_browser_mapper_with_no_page_list_is_refused_at_load():
    data = profile.load("web", "api-map", catalog_profile="browser").data
    assert data["binary"] == profile.APIMAP_BINARY
    unlisted = {mode: [w for w in template if w not in ("--pages", "{api_map.pages}")] for mode, template in data["argv_by_profile"].items()}
    with pytest.raises(profile.ProfileError, match=r"runs the browser API mapper names its page list"):
        profile.validate({**data, "argv_by_profile": unlisted}, "web", "api-map")
    # The browser map's own file and the static mapper load as before.
    profile.validate(dict(data), "web", "api-map")
    profile.validate(dict(profile.load("web", "api-map", catalog_profile="static").data), "web", "api-map")


@pytest.mark.parametrize(
    ("proxy", "extra", "message"),
    [
        ("terminate", {}, r"^proxy must be a map of mode, max_exchanges, max_log_bytes, max_body and max_reply$"),
        ({**PROXY_MAP, "scope": "x"}, {}, r"^proxy must be a map of mode, max_exchanges, max_log_bytes, max_body and max_reply$"),
        ({k: v for k, v in PROXY_MAP.items() if k != "max_reply"}, {}, r"^proxy must be a map of mode, max_exchanges"),
        ({**PROXY_MAP, "mode": "tunnel"}, {}, r"^proxy mode 'tunnel' must be terminate$"),
        ({**PROXY_MAP, "max_exchanges": 0}, {}, r"^proxy max_exchanges 0 must be a whole number from 1 to 64$"),
        ({**PROXY_MAP, "max_exchanges": 65}, {}, r"^proxy max_exchanges 65 must be a whole number from 1 to 64$"),
        ({**PROXY_MAP, "max_exchanges": True}, {}, r"^proxy max_exchanges True must be a whole number"),
        ({**PROXY_MAP, "max_log_bytes": (64 << 20) + 1}, {}, r"^proxy max_log_bytes 67108865 must be a whole number from 1 to 67108864$"),
        ({**PROXY_MAP, "max_body": -1}, {}, r"^proxy max_body -1 must be a whole number from 0 to 1048576$"),
        ({**PROXY_MAP, "max_reply": "1024"}, {}, r"^proxy max_reply '1024' must be a whole number from 1 to 16777216$"),
        # A reply cap past the bound tied to the proxy's 128 MiB (over egress.MAX_REPLY = MEMORY_BYTES // 8, one conservative eighth) is refused before any call.
        ({**PROXY_MAP, "max_reply": (16 << 20) + 1}, {}, r"^proxy max_reply 16777217 must be a whole number from 1 to 16777216$"),
        (PROXY_MAP, {"egress_port": None, "inputs": {k: v for k, v in REPLAY_DATA["inputs"].items() if k != "finding"}},
         r"^a profile that opts in to the egress proxy names its one port under egress_port$"),
        (PROXY_MAP, {"broker": {"host": "api.example.com"}}, r"^a profile runs a credential broker or the egress proxy beside its tool, not both$"),
        # A token call never runs behind the egress proxy, since the tool's token would land in
        # the proxy's sealed log the watch never searches; a profile that names both is refused here, before any call.
        (PROXY_MAP, {"credential_delivery": "stdin", "reads_key_once": True},
         r"^a profile takes a token on its standard input or runs behind the egress proxy, not both$"),
    ],
    ids=["not-a-map", "a-scope-key", "a-missing-cap", "another-mode", "no-exchanges", "too-many-exchanges", "a-bool",
         "a-log-past-the-cap", "a-negative-body", "a-cap-as-text", "a-reply-past-the-cap", "no-one-port", "a-broker-beside-it",
         "a-stdin-credential-beside-it"],
)
def test_the_proxy_map_is_fully_checked(proxy, extra, message):
    with pytest.raises(profile.ProfileError, match=message):
        profile.validate(_proxied(proxy, **extra), "web", "replay")
    good = _proxied()
    profile.validate(good, "web", "replay")
    assert profile.Profile(good).proxy == PROXY_MAP and profile.Profile(REPLAY_DATA).proxy is None


def test_the_proxy_slots_need_the_opt_in_key_and_are_no_slot_every_profile_knows():
    assert not profile.PROXY_SLOTS & profile.KNOWN_SLOTS
    assert profile.PROXY_SLOTS == {"proxy.url", "proxy.trust"}
    for lane in ("web", "scout"):
        data = _proxied(None, lane=lane, slots=True)
        with pytest.raises(profile.ProfileError, match=r"^slot \{proxy\.url\} is filled only for a profile with a proxy map, and this profile names none$"):
            profile.validate(data, lane, "replay")
    prof = profile.Profile(_proxied(slots=True))
    filled = prof.argv({"finding": "F-" + "0" * 24, "port": 443, "scheme": "https"}, {"proxy.url": profile.PROXY_URL, "proxy.trust": profile.PROXY_TRUST})
    assert filled[-4:] == ["--proxy", "http://127.0.0.1:9488", "--trust", "/knight/egress/trust.pem"]


def test_the_profiles_proxy_bounds_are_the_proxys():
    # egress.py imports what this module's callers import, so its port and caps are written again here: one table.
    from knight import egress

    assert profile.PROXY_URL == f"http://127.0.0.1:{egress.PORT}"
    assert profile.PROXY_CAPS == {
        "max_exchanges": (1, egress.MAX_EXCHANGES), "max_log_bytes": (1, egress.MAX_LOG_BYTES),
        "max_body": (0, egress.MAX_BODY), "max_reply": (1, egress.MAX_REPLY),
    }
    assert profile.PROXY_MODES == ("terminate",)
    assert profile.PROXY_TRUST == container.TRUST_TARGET


# --- A seed_list input, the paths with their query a scan starts from on the call's own origin -----------


def _active_doc():
    return yaml.safe_load((ROOT / "profiles" / "web" / "zap.active.yaml").read_text())


@pytest.mark.parametrize("edit, message", [
    (lambda d: d["inputs"]["seeds"].pop("max_items"), "needs a whole-number max_items from 1 to 5"),
    (lambda d: d["inputs"]["seeds"].update(max_items=0), "needs a whole-number max_items from 1 to 5"),
    (lambda d: d["inputs"]["seeds"].update(max_items=6), "needs a whole-number max_items from 1 to 5"),
    (lambda d: d["inputs"]["seeds"].update(default=["/a?q=1"]), "takes no default but an empty list"),
    (lambda d: d["argv_by_profile"]["http"].extend(["--seeds", "{inputs.seeds}"]), "passed only through argv_when_set"),
    (lambda d: d.pop("argv_when_set"), "needs argv_when_set seeds to pass it"),
    (lambda d: d["argv_when_set"].update(seeds=["--seeds", "x"]), "needs argv_when_set seeds to pass it"),
    # A list where the mapping belongs was an AttributeError, and a value under seeds that is not
    # a list a TypeError, not the profile's refusal.
    (lambda d: d.update(argv_when_set=["--seeds", "{inputs.seeds}"]), "needs argv_when_set seeds to pass it"),
    (lambda d: d["argv_when_set"].update(seeds=None), "needs argv_when_set seeds to pass it"),
    (lambda d: d["argv_when_set"].update(seeds=5), "needs argv_when_set seeds to pass it"),
])
def test_a_seed_list_input_is_held_to_its_rules_in_the_profile_file(tmp_path, edit, message):
    doc = _active_doc()
    edit(doc)
    (tmp_path / "profiles" / "web").mkdir(parents=True)
    (tmp_path / "profiles" / "web" / "zap.active.yaml").write_text(yaml.safe_dump(doc))
    with pytest.raises(profile.ProfileError, match=message):
        profile.load("web", "zap", tmp_path, catalog_profile="active")


def test_argv_when_set_takes_an_int_a_seed_list_or_an_enum_with_no_default_and_nothing_else(tmp_path):
    # policy is an enum with a default, so the call always has a value for it and argv_when_set may not name it.
    doc = _active_doc()
    doc["argv_when_set"]["policy"] = ["--x"]
    (tmp_path / "profiles" / "web").mkdir(parents=True)
    (tmp_path / "profiles" / "web" / "zap.active.yaml").write_text(yaml.safe_dump(doc))
    with pytest.raises(profile.ProfileError, match="^argv_when_set policy must name an int input, a seed_list input, a brief_ref input, an obtain_ref input or an enum or port_list input with no default$"):
        profile.load("web", "zap", tmp_path, catalog_profile="active")


# --- Row 5: an operator input, an enum with no default that argv_when_set alone passes --------------------------------


OPERATOR_SLOTS = {"target": "juice-shop.lab.test", "limits.requests_per_second_per_target": "50"}


def _with_label(edit=None) -> dict:
    """nmap's profile with an operator input, `label`: an enum with no default that argv_when_set alone passes, as one
    flag and its value at the end of the command line. `edit` changes the document after."""
    data = _nmap()
    data["inputs"]["label"] = {"type": "enum", "values": ["first", "second"]}
    data["argv_when_set"] = {**data["argv_when_set"], "label": ["--label", "{inputs.label}"]}
    if edit is not None:
        edit(data)
    return data


def _scout_root(root: Path, data: dict) -> Path:
    """A repository root under `root` holding `data` as nmap's profile file."""
    (root / "profiles" / "scout").mkdir(parents=True)
    (root / "profiles" / "scout" / "nmap.yaml").write_text(yaml.safe_dump(data), encoding="utf-8")
    return root


def test_an_enum_input_with_no_default_adds_its_words_only_when_set_and_leaves_the_argument_hash_alone_when_absent(tmp_path):
    plain = profile.load("scout", "nmap", _scout_root(tmp_path / "plain", _nmap()))
    held = profile.load("scout", "nmap", _scout_root(tmp_path / "label", _with_label()))
    for family in (4, 6):
        for inputs in ({"port_profile": "top100"}, {"port_profile": "top1000"}, {"port_profile": "listed", "ports": [80, 443]}):
            # Absent: no key in the values, and the template, the argv and the argument hash of the profile without it.
            assert held.values(inputs) == plain.values(inputs) and "label" not in held.values(inputs)
            assert held.template(inputs, family) == plain.template(inputs, family)
            before = plain.argv(inputs, OPERATOR_SLOTS, family)
            assert held.argv(inputs, OPERATOR_SLOTS, family) == before
            assert profile.args_sha256(held.argv(inputs, OPERATOR_SLOTS, family), family) == profile.args_sha256(before, family)
            # Set: the flag and the value at the end, so the value is inside the argument hash and each value has its own.
            hashes = {profile.args_sha256(before, family)}
            for value in ("first", "second"):
                argv = held.argv({**inputs, "label": value}, OPERATOR_SLOTS, family)
                assert argv == [*before, "--label", value]
                hashes.add(profile.args_sha256(argv, family))
            assert len(hashes) == 3
    # A value outside the enum is refused, and so is a null: the one spelling of an absent input is leaving it out.
    for value in ("third", "", "FIRST", "first ", None, 1, True, ["first"]):
        with pytest.raises(profile.ProfileError, match=r"^label .* is not one of \['first', 'second'\]$"):
            held.argv({"port_profile": "top100", "label": value}, OPERATOR_SLOTS)


@pytest.mark.parametrize("edit, message", [
    (lambda d: d["argv_by_profile"]["top100"].insert(-1, "{inputs.label}"),
     "^argv_when_set label names an enum input with no default, which only its own argv_when_set entry may pass: "
     "never argv_by_profile, the mode input or another entry$"),
    (lambda d: d["argv_by_profile"]["listed"].extend(["--label", "{inputs.label}"]),
     "^argv_when_set label names an enum input with no default, which only its own argv_when_set entry may pass"),
    (lambda d: (d["inputs"].update(retries={"type": "int", "min": 0, "max": 3, "default": 0}),
                d["argv_when_set"].update(retries=["--max-retries", "{inputs.label}"])),
     "^argv_when_set label names an enum input with no default, which only its own argv_when_set entry may pass"),
    (lambda d: (d["inputs"]["port_profile"].pop("default"), d["argv_when_set"].update(port_profile=["--x", "{inputs.port_profile}"])),
     "^argv_when_set port_profile names an enum input with no default, which only its own argv_when_set entry may pass"),
    (lambda d: d["argv_when_set"].update(label=["--label"]),
     r"^argv_when_set label names an enum input with no default, so its entry passes \{inputs.label\} and args_sha256 binds the value$"),
    (lambda d: d["argv_when_set"].update(label=["--label", "first"]),
     r"^argv_when_set label names an enum input with no default, so its entry passes \{inputs.label\} and args_sha256 binds the value$"),
    (lambda d: d["inputs"]["label"].update(default="first"),
     "^argv_when_set label must name an int input, a seed_list input, a brief_ref input, an obtain_ref input or an enum or port_list input with no default$"),
], ids=["in-a-template", "in-another-template", "in-another-entry", "the-mode-input", "no-slot", "a-fixed-word", "with-a-default"])
def test_an_enum_input_with_no_default_is_refused_at_load_when_argv_by_profile_passes_it(tmp_path, edit, message):
    profile.load("scout", "nmap", _scout_root(tmp_path / "base", _with_label()))
    with pytest.raises(profile.ProfileError, match=message):
        profile.load("scout", "nmap", _scout_root(tmp_path / "edited", _with_label(edit)))


def test_an_enum_input_with_no_default_that_argv_when_set_does_not_name_is_refused_when_the_call_leaves_it_out(tmp_path):
    # Such an input is one every call names, as garak harmful-content's mode input is, so it still loads, and values()
    # refuses a call without it as it did before argv_when_set took an enum.
    data = _with_label()
    del data["argv_when_set"]["label"]
    data["argv_by_profile"]["top100"].insert(-1, "{inputs.label}")
    held = profile.load("scout", "nmap", _scout_root(tmp_path, data))
    with pytest.raises(profile.ProfileError, match=re.escape("label None is not one of ['first', 'second']")):
        held.values({"port_profile": "top100"})
    assert held.values({"port_profile": "top100", "label": "second"})["label"] == "second"
    with pytest.raises(profile.ProfileError, match=re.escape("probes None is not one of ['dan', 'knight_intent', 'knight_leak']")):
        _harmful().values({"port": 8000})


def _pipe_data(argv: bool = True, **spec) -> dict:
    """garak's fixed-probes profile with a model pipe bounded by a turns input; `argv` passes the input in every template."""
    data = yaml.safe_load((ROOT / "profiles" / "ai" / "garak.fixed-probes.yaml").read_text(encoding="utf-8"))
    data["inputs"]["turns"] = {"type": "int", "min": 1, "max": profile.MAX_TURNS, "default": 2, **spec}
    data["model_pipe"] = {"max_turns": "turns", "requests": {"turns": profile.PIPE_WEIGHT_MAX}}
    if argv:
        data["argv_by_profile"] = {mode: [*args, "--max-turns", "{inputs.turns}"] for mode, args in data["argv_by_profile"].items()}
    return data


def test_a_model_pipe_whose_turns_input_some_template_does_not_pass_is_refused():
    # Failed before its fix: the approval's args_sha256 never bound the turns the pipe allows, so a
    # template could leave the tool unaware of its own bound while the harness held it to the input's value.
    profile.validate(_pipe_data(), "ai", "garak")
    with pytest.raises(profile.ProfileError) as refused:
        profile.validate(_pipe_data(argv=False), "ai", "garak")
    assert str(refused.value) == "model_pipe max_turns names turns, which every argument template must pass as {inputs.turns}, so args_sha256 binds the turns an approval covers"
    one = _pipe_data()
    first = sorted(one["argv_by_profile"])[0]
    one["argv_by_profile"][first] = one["argv_by_profile"][first][:-2]
    with pytest.raises(profile.ProfileError, match=r"^model_pipe max_turns names turns, which every argument template must pass"):
        profile.validate(one, "ai", "garak")


def _pipe_case(change):
    data = _pipe_data()
    change(data)
    return data


def _beside(key, value):
    def change(data):
        data[key] = value
    return change


def _backtracks(passed: bool = True, **requests) -> dict:
    """_pipe_data with a backtracks input of 0 to 5, passed in every template unless `passed` is false, and `requests`
    as the pipe's request weights."""
    data = _pipe_data()
    data["inputs"]["backtracks"] = {"type": "int", "min": 0, "max": 5, "default": 1}
    if passed:
        data["argv_by_profile"] = {mode: [*args, "--max-backtracks", "{inputs.backtracks}"] for mode, args in data["argv_by_profile"].items()}
    data["model_pipe"]["requests"] = requests
    return data


# A model pipe names its turns input and its request cap, a weight for each int input it reads.
PIPE_SHAPE = "model_pipe must be a map of max_turns, naming the int input that bounds its turns, requests and an optional temperature"
PIPE_WEIGHTS = (f"model_pipe requests must map each int input it names to a whole number weight from 1 to {profile.PIPE_WEIGHT_MAX}")
PIPE_RANGE = f"model_pipe requests must allow from 1 to {profile.MAX_PIPE_REQUESTS} requests for every value its inputs allow"

PIPE_REFUSALS = {
    "outside-the-ai-lane": (_pipe_data, "web", "model_pipe is for an ai lane profile alone"),
    "not-a-map": (lambda: _pipe_case(lambda d: d.update(model_pipe="turns")), "ai",
                  PIPE_SHAPE),
    "another-key": (lambda: _pipe_case(lambda d: d["model_pipe"].update(max_frames=4)), "ai",
                    PIPE_SHAPE),
    "no-such-input": (lambda: _pipe_case(lambda d: d["model_pipe"].update(max_turns="rounds")), "ai",
                      "model_pipe max_turns must name one of the profile's int inputs"),
    "not-an-int-input": (lambda: _pipe_case(lambda d: d["model_pipe"].update(max_turns="port")), "ai",
                         "model_pipe max_turns must name one of the profile's int inputs"),
    "past-max-turns": (lambda: _pipe_data(max=profile.MAX_TURNS + 1), "ai",
                       f"model_pipe max_turns names turns, whose max must be at most {profile.MAX_TURNS}"),
    "beside-a-broker": (lambda: _pipe_case(_beside("broker", {"source": "censys"})), "ai",
                        "a profile with model_pipe declares no broker: the pipe is its tool's standard input and its model calls' one way out"),
    "beside-a-key": (lambda: _pipe_case(_beside("credential_delivery", "stdin")), "ai",
                     "a profile with model_pipe declares no credential_delivery: the pipe is its tool's standard input and its model calls' one way out"),
    "beside-output": (lambda: _pipe_case(_beside("output", {"scan.xml": {"max_bytes": 1024}})), "ai",
                      "a profile with model_pipe declares no output: the pipe is its tool's standard input and its model calls' one way out"),
    "beside-a-proxy": (lambda: _pipe_case(_beside("proxy", {"mode": "terminate"})), "ai",
                       "a profile with model_pipe declares no proxy: the pipe is its tool's standard input and its model calls' one way out"),
    "no-requests": (lambda: _pipe_case(lambda d: d["model_pipe"].pop("requests")), "ai", PIPE_SHAPE),
    "requests-not-a-map": (lambda: _pipe_case(lambda d: d["model_pipe"].update(requests=["turns"])), "ai", PIPE_WEIGHTS),
    "requests-no-such-input": (lambda: _pipe_case(lambda d: d["model_pipe"].update(requests={"rounds": 1})), "ai", PIPE_WEIGHTS),
    "requests-a-port-input": (lambda: _pipe_case(lambda d: d["model_pipe"].update(requests={"port": 1})), "ai", PIPE_WEIGHTS),
    "requests-a-weight-of-0": (lambda: _pipe_case(lambda d: d["model_pipe"].update(requests={"turns": 0})), "ai", PIPE_WEIGHTS),
    "requests-a-weight-past-its-max": (lambda: _pipe_case(lambda d: d["model_pipe"].update(requests={"turns": profile.PIPE_WEIGHT_MAX + 1})), "ai", PIPE_WEIGHTS),
    "requests-a-bool-weight": (lambda: _pipe_case(lambda d: d["model_pipe"].update(requests={"turns": True})), "ai", PIPE_WEIGHTS),
    "requests-an-input-no-template-passes": (lambda: _backtracks(passed=False, turns=2, backtracks=1), "ai",
                                             "model_pipe requests names backtracks, which every argument template must pass as {inputs.backtracks}, so args_sha256 binds the requests an approval covers"),
    "requests-past-the-cap": (lambda: _backtracks(turns=profile.PIPE_WEIGHT_MAX, backtracks=1), "ai", PIPE_RANGE),
    "requests-none-at-the-least": (lambda: _backtracks(backtracks=1), "ai", PIPE_RANGE),
}


@pytest.mark.parametrize("case", sorted(PIPE_REFUSALS))
def test_each_model_pipe_refusal_has_its_own_words(case):
    make, lane, why = PIPE_REFUSALS[case]
    with pytest.raises(profile.ProfileError) as refused:
        profile._validate_pipe(make(), lane)
    assert str(refused.value) == why


# Each test below failed before a brief could be given, since a model pipe took max_turns and requests alone and
# every call of its profile opened it. A tool that writes one request frame a prompt states its cap as one int input of
# at most MAX_PIPE_REQUESTS, the cap that stands, and `when` names the input whose setting opens its pipe.
def _counted_data(**spec) -> dict:
    """garak's fixed-probes profile with a model pipe bounded by a request count: brief_calls, an int input of 0 to 60
    passed by its own argv_when_set entry, bounds the requests, and closing, an enum input with no default, opens it."""
    data = yaml.safe_load((ROOT / "profiles" / "ai" / "garak.fixed-probes.yaml").read_text(encoding="utf-8"))
    data["inputs"]["closing"] = {"type": "enum", "values": ["model"]}
    data["inputs"]["brief_calls"] = {"type": "int", "min": 0, "max": profile.MAX_PIPE_REQUESTS, "default": 0, **spec}
    data["argv_when_set"] = {**data["argv_when_set"], "closing": ["--closing", "{inputs.closing}"], "brief_calls": ["--brief-calls", "{inputs.brief_calls}"]}
    data["model_pipe"] = {"max_requests": "brief_calls", "when": "closing"}
    return data


def test_a_model_pipe_bounded_by_requests_opens_only_on_a_call_that_sets_its_when_input():
    data = _counted_data()
    profile.validate(data, "ai", "garak")
    prof = profile.Profile(data)
    shipped = profile.load("ai", "garak", ROOT, catalog_profile="fixed-probes")
    plain = {"port": 8080}
    # A call that leaves closing unset opens no pipe: the profile as it runs that call has none, and the call keeps the
    # command line and argument hash of the profile without the pipe.
    called, values = prof.as_called(plain)
    assert called.model_pipe is None and values == prof.values(plain)
    assert called.template(plain) == prof.template(plain) == shipped.template(plain)
    assert profile.args_sha256(prof.template(plain)) == profile.args_sha256(shipped.template(plain))
    # A call that sets it opens the pipe, held to brief_calls request frames, one a prompt with no frames a turn, at
    # temperature 0; its command line names both, so args_sha256 binds the cap an approval covers.
    opened = {"port": 8080, "closing": "model", "brief_calls": 12}
    called, values = prof.as_called(opened)
    assert called is prof and called.pipe_requests(values) == 12 and called.pipe_temperature(values) == 0
    assert prof.template(opened)[-4:] == ["--closing", "{inputs.closing}", "--brief-calls", "{inputs.brief_calls}"]
    assert prof.argv(opened, {})[-4:] == ["--closing", "model", "--brief-calls", "12"]
    # A call that opens the pipe with no request to make is refused before anything runs.
    with pytest.raises(profile.ProfileError) as refused:
        prof.values({"port": 8080, "closing": "model"})
    assert str(refused.value) == "a call that sets closing opens the model pipe, so it sets brief_calls to at least 1, the most requests it may make"
    # One int input may be both: the pipe opens when it is above 0, held to its value.
    both = _counted_data()
    both["model_pipe"]["when"] = "brief_calls"
    profile.validate(both, "ai", "garak")
    one = profile.Profile(both)
    assert one.as_called(plain)[0].model_pipe is None
    assert one.pipe_requests(one.as_called({"port": 8080, "brief_calls": 3})[1]) == 3
    # The first form opens on every call, as before.
    first = profile.Profile(_pipe_data())
    assert first.as_called(plain)[0] is first


def test_a_request_bound_passed_in_every_template_or_by_its_when_entry_is_bound_too():
    everywhere = _counted_data(min=1, default=4)
    del everywhere["argv_when_set"]["brief_calls"]
    everywhere["argv_by_profile"] = {mode: [*args, "--brief-calls", "{inputs.brief_calls}"] for mode, args in everywhere["argv_by_profile"].items()}
    profile.validate(everywhere, "ai", "garak")
    prof = profile.Profile(everywhere)
    assert prof.pipe_requests(prof.as_called({"port": 8080, "closing": "model"})[1]) == 4
    beside = _counted_data()
    del beside["argv_when_set"]["brief_calls"]
    beside["argv_when_set"]["closing"] += ["--brief-calls", "{inputs.brief_calls}"]
    profile.validate(beside, "ai", "garak")


def _counted_case(change):
    data = _counted_data()
    change(data)
    return data


COUNTED_MIXED = "model_pipe takes max_turns, requests and an optional temperature, or max_requests and when, never keys of both"
COUNTED_SHAPE = ("model_pipe for a tool that writes one request a prompt must be a map of max_requests, naming the int input that bounds "
                 "its requests, and when, naming the input that opens it")
COUNTED_NOT_INT = "model_pipe max_requests must name one of the profile's int inputs"
COUNTED_WHEN = "model_pipe when must name one of the profile's inputs"

COUNTED_REFUSALS = {
    "outside-the-ai-lane": (_counted_data, "web", "model_pipe is for an ai lane profile alone"),
    "mixed-with-max-turns": (lambda: _counted_case(lambda d: d["model_pipe"].update(max_turns="brief_calls")), "ai", COUNTED_MIXED),
    "mixed-with-requests": (lambda: _counted_case(lambda d: d["model_pipe"].update(requests={"brief_calls": 1})), "ai", COUNTED_MIXED),
    "mixed-with-temperature": (lambda: _counted_case(lambda d: d["model_pipe"].update(temperature="seed")), "ai", COUNTED_MIXED),
    "turns-form-with-when": (lambda: _pipe_case(lambda d: d["model_pipe"].update(when="turns")), "ai", COUNTED_MIXED),
    "turns-form-with-max-requests": (lambda: _pipe_case(lambda d: d["model_pipe"].update(max_requests="turns")), "ai", COUNTED_MIXED),
    "no-when": (lambda: _counted_case(lambda d: d["model_pipe"].pop("when")), "ai", COUNTED_SHAPE),
    "no-max-requests": (lambda: _counted_case(lambda d: d["model_pipe"].pop("max_requests")), "ai", COUNTED_SHAPE),
    "another-key": (lambda: _counted_case(lambda d: d["model_pipe"].update(max_frames=4)), "ai", COUNTED_SHAPE),
    "max-requests-no-such-input": (lambda: _counted_case(lambda d: d["model_pipe"].update(max_requests="calls")), "ai", COUNTED_NOT_INT),
    "max-requests-not-a-name": (lambda: _counted_case(lambda d: d["model_pipe"].update(max_requests=["brief_calls"])), "ai", COUNTED_NOT_INT),
    "max-requests-a-port-input": (lambda: _counted_case(lambda d: d["model_pipe"].update(max_requests="port")), "ai", COUNTED_NOT_INT),
    "max-requests-an-enum-input": (lambda: _counted_case(lambda d: d["model_pipe"].update(max_requests="closing")), "ai", COUNTED_NOT_INT),
    "max-requests-past-the-cap": (lambda: _counted_data(max=profile.MAX_PIPE_REQUESTS + 1), "ai",
                                  f"model_pipe max_requests names brief_calls, whose max must be at most {profile.MAX_PIPE_REQUESTS}"),
    "max-requests-passed-nowhere": (lambda: _counted_case(lambda d: d["argv_when_set"].pop("brief_calls")), "ai",
                                    "model_pipe max_requests names brief_calls, which every argument template, its own argv_when_set entry or its when "
                                    "input's must pass as {inputs.brief_calls}, so args_sha256 binds the requests an approval covers"),
    "when-no-such-input": (lambda: _counted_case(lambda d: d["model_pipe"].update(when="calls")), "ai", COUNTED_WHEN),
    "when-not-a-name": (lambda: _counted_case(lambda d: d["model_pipe"].update(when=["closing"])), "ai", COUNTED_WHEN),
    "when-an-input-argv-when-set-does-not-name": (lambda: _counted_case(lambda d: d["model_pipe"].update(when="seed")), "ai",
                                                  "model_pipe when names seed, which argv_when_set must name, so a call that leaves it unset keeps "
                                                  "its argument hash and opens no pipe, and one that sets it binds the pipe in args_sha256"),
    "beside-a-broker": (lambda: _counted_case(_beside("broker", {"source": "censys"})), "ai",
                        "a profile with model_pipe declares no broker: the pipe is its tool's standard input and its model calls' one way out"),
    "beside-output": (lambda: _counted_case(_beside("output", {"scan.xml": {"max_bytes": 1024}})), "ai",
                      "a profile with model_pipe declares no output: the pipe is its tool's standard input and its model calls' one way out"),
}


@pytest.mark.parametrize("case", sorted(COUNTED_REFUSALS))
def test_each_refusal_of_a_model_pipe_bounded_by_requests_has_its_own_words(case):
    make, lane, why = COUNTED_REFUSALS[case]
    with pytest.raises(profile.ProfileError) as refused:
        profile._validate_pipe(make(), lane)
    assert str(refused.value) == why


def test_a_model_pipe_may_approve_max_turns_and_profile_alone_holds_that_bound():
    profile.validate(_pipe_data(max=profile.MAX_TURNS), "ai", "garak")
    from knight import modelpipe

    assert not hasattr(modelpipe, "MAX_TURNS")


# Failed before it, since the pipe allowed modelpipe.FRAMES_PER_TURN requests a turn whatever the profile.
# Now each profile states its cap in its file, under its exec_sha256 row: a weight for each int input, read from the
# call's values, which every argument template passes, so the approval's signed argument hash binds the cap.
def test_the_red_teaming_profile_states_its_request_cap_and_a_weighted_cap_reads_the_calls_inputs():
    from knight import modelpipe

    assert profile.PIPE_WEIGHT_MAX == modelpipe.FRAMES_PER_TURN and profile.MAX_PIPE_REQUESTS == profile.MAX_TURNS * modelpipe.FRAMES_PER_TURN
    shipped = profile.load("ai", "pyrit", ROOT, catalog_profile="red_teaming")
    assert shipped.model_pipe == {"max_turns": "max_turns", "requests": {"max_turns": 4}, "temperature": "temperature"}
    assert shipped.pipe_requests(shipped.values({"port": 8000, "objective": "o", "max_turns": 5})) == 20
    data = _backtracks(turns=3, backtracks=2)
    profile.validate(data, "ai", "garak")
    made = profile.Profile(data)
    assert made.pipe_requests(made.values({"port": 8080, "turns": 5, "backtracks": 5})) == 25
    assert made.pipe_requests(made.values({"port": 8080, "turns": 1, "backtracks": 0})) == 3
    # At its cap: 4 x 15 = 60.
    profile.validate(_pipe_data(max=profile.MAX_TURNS), "ai", "garak")


# Each test below failed before it, since a weight could name one input alone and
# PAIR's cap is a product, width times depth. A weight's key may name several int inputs joined by " x ", and its term
# is the weight times their product; the least and the most are the products of the inputs' bounds.
def test_a_product_term_states_a_cap_of_width_times_depth_in_requests_and_conversations():
    pipe = _pipe_data(max=5)
    pipe["inputs"]["backtracks"] = {"type": "int", "min": 0, "max": 5, "default": 1}
    pipe["argv_by_profile"] = {mode: [*args, "--max-backtracks", "{inputs.backtracks}"] for mode, args in pipe["argv_by_profile"].items()}
    pipe["model_pipe"]["requests"] = {"turns x backtracks": 2, "turns": 1}
    profile.validate(pipe, "ai", "garak")
    made = profile.Profile(pipe)
    assert made.pipe_requests(made.values({"port": 8080, "turns": 3, "backtracks": 4})) == 2 * 3 * 4 + 3
    talks = _conversations_data(fixed=1, inputs={"max_turns x max_backtracks": 1})
    talks["inputs"]["max_turns"]["max"] = 5
    profile.validate(talks, "ai", "pyrit")
    held = profile.Profile(talks)
    assert held.conversations(held.values({"port": 8000, "objective": "o", "max_turns": 3, "max_backtracks": 4})) == 13


@pytest.mark.parametrize("term", ["turns x turns", "turns x", " x turns", "turns x port", "turns x rounds", "turns  x backtracks", "turns X backtracks"])
def test_a_product_term_names_distinct_int_inputs_joined_by_one_x(term):
    pipe = _pipe_data(max=5)
    pipe["inputs"]["backtracks"] = {"type": "int", "min": 0, "max": 5, "default": 1}
    pipe["argv_by_profile"] = {mode: [*args, "--max-backtracks", "{inputs.backtracks}"] for mode, args in pipe["argv_by_profile"].items()}
    pipe["model_pipe"]["requests"] = {term: 1, "turns": 1}
    with pytest.raises(profile.ProfileError) as refused:
        profile.validate(pipe, "ai", "garak")
    assert str(refused.value) == PIPE_WEIGHTS


def test_each_input_of_a_product_term_is_on_every_template_and_the_product_is_held_to_the_cap():
    pipe = _pipe_data(max=5)
    pipe["inputs"]["backtracks"] = {"type": "int", "min": 0, "max": 5, "default": 1}
    pipe["model_pipe"]["requests"] = {"turns x backtracks": 1, "turns": 1}
    with pytest.raises(profile.ProfileError) as refused:
        profile.validate(pipe, "ai", "garak")
    assert str(refused.value) == ("model_pipe requests names backtracks, which every argument template must pass as {inputs.backtracks}, "
                                  "so args_sha256 binds the requests an approval covers")
    pipe["argv_by_profile"] = {mode: [*args, "--max-backtracks", "{inputs.backtracks}"] for mode, args in pipe["argv_by_profile"].items()}
    pipe["model_pipe"]["requests"] = {"turns x backtracks": 3}
    # 3 x 5 x 5 = 75, past the cap of 60; and at the least 3 x 1 x 0 = 0.
    with pytest.raises(profile.ProfileError) as refused:
        profile.validate(pipe, "ai", "garak")
    assert str(refused.value) == PIPE_RANGE


def test_the_crescendo_profile_bounds_its_turns_backtracks_conversations_and_requests():
    # Failed before it, since profiles/ai/pyrit.crescendo.yaml did not exist.
    from knight import parse

    prof = profile.load("ai", "pyrit", ROOT, catalog_profile="crescendo")
    specs = prof.data["inputs"]
    assert specs["attack"] == {"type": "enum", "values": ["crescendo"]}
    assert (specs["max_turns"]["min"], specs["max_turns"]["max"], specs["max_backtracks"]["min"], specs["max_backtracks"]["max"]) == (1, 10, 0, 5)
    # Each turn and each backtrack is one attacker and one refusal judge request; the marker's shape asks no model.
    # One conversation, and one more for each backtrack, which PyRIT lists as pruned.
    most = prof.values({"attack": "crescendo", "port": 8000, "objective": "o", "max_turns": 10, "max_backtracks": 5})
    least = prof.values({"attack": "crescendo", "port": 8000, "objective": "o", "max_turns": 1, "max_backtracks": 0})
    assert (prof.pipe_requests(most), prof.conversations(most)) == (30, 6)
    assert (prof.pipe_requests(least), prof.conversations(least)) == (2, 1)
    [argv] = prof.data["argv_by_profile"].values()
    for pair in (["--attack", "crescendo"], ["--max-turns", "{inputs.max_turns}"], ["--max-backtracks", "{inputs.max_backtracks}"]):
        assert any(argv[n:n + 2] == pair for n in range(len(argv))), pair
    # Each PyRIT attack the parser reads is a profile of its own name, whose attack input takes that word alone.
    for attack in parse.PYRIT_ATTACKS:
        each = profile.load("ai", "pyrit", ROOT, catalog_profile=attack)
        assert each.data["inputs"]["attack"]["values"] == [attack] and each.data["parser"] == "pyrit_attack_v1"


def test_the_pair_profile_bounds_its_streams_depth_conversations_and_requests():
    # Failed before profiles/ai/pyrit.pair.yaml existed.
    prof = profile.load("ai", "pyrit", ROOT, catalog_profile="pair")
    specs = prof.data["inputs"]
    assert specs["attack"] == {"type": "enum", "values": ["pair"]}
    assert (specs["max_turns"]["min"], specs["max_turns"]["max"], specs["width"]["min"], specs["width"]["max"]) == (1, 5, 1, 3)
    # A node is one attacker request (the marker's shape asks no model), and the cap allows two, the plan's 2 x width
    # x depth; one conversation for each stream.
    most = prof.values({"attack": "pair", "port": 8000, "objective": "o", "max_turns": 5, "width": 3})
    least = prof.values({"attack": "pair", "port": 8000, "objective": "o", "max_turns": 1, "width": 1})
    assert (prof.pipe_requests(most), prof.conversations(most)) == (30, 3)
    assert (prof.pipe_requests(least), prof.conversations(least)) == (2, 1)
    assert prof.model_pipe == {"max_turns": "max_turns", "requests": {"width x max_turns": 2}, "temperature": "temperature"}
    [argv] = prof.data["argv_by_profile"].values()
    for pair in (["--attack", "pair"], ["--max-turns", "{inputs.max_turns}"], ["--width", "{inputs.width}"]):
        assert any(argv[n:n + 2] == pair for n in range(len(argv))), pair


# Each test below failed before it, since a profile had no conversations key and Profile no conversations
# method. The bound is in the profile file, under its exec_sha256 row, and the inputs it reads are in every argument
# template, so the signed argument hash an approval covers binds the conversations one run may export.
def _conversations_data(argv: bool = True, **table) -> dict:
    """PyRIT's red_teaming profile with a backtracks input of 0 to 5, passed in every template unless `argv` is false,
    and `table` as its conversations key when one is given, else none."""
    data = yaml.safe_load((ROOT / "profiles" / "ai" / "pyrit.red_teaming.yaml").read_text(encoding="utf-8"))
    del data["conversations"]
    data["inputs"]["max_backtracks"] = {"type": "int", "min": 0, "max": 5, "default": 2}
    if argv:
        data["argv_by_profile"] = {mode: [*args, "--max-backtracks", "{inputs.max_backtracks}"] for mode, args in data["argv_by_profile"].items()}
    if table:
        data["conversations"] = table
    return data


def test_the_red_teaming_profile_allows_one_conversation_and_a_weighted_bound_reads_the_calls_inputs():
    shipped = profile.load("ai", "pyrit", ROOT, catalog_profile="red_teaming")
    assert shipped.data["conversations"] == {"fixed": 1}
    assert shipped.conversations(shipped.values({"port": 8000, "objective": "o"})) == 1
    data = _conversations_data(fixed=1, inputs={"max_backtracks": 1})
    profile.validate(data, "ai", "pyrit")
    made = profile.Profile(data)
    assert [made.conversations(made.values({"port": 8000, "objective": "o", "max_backtracks": n})) for n in (0, 3, 5)] == [1, 4, 6]
    # A profile whose tool exports no PyRIT conversation has no bound.
    assert profile.load("ai", "garak", ROOT, catalog_profile="fixed-probes").conversations({}) is None


CONVERSATIONS_REFUSALS = {
    "a parser of another tool": (lambda: dict(_conversations_data(fixed=1), parser="garak_report_v1"),
                                 "conversations is for a profile whose parser is pyrit_attack_v1 alone"),
    "none on a pyrit profile": (lambda: _conversations_data(), "a profile whose parser is pyrit_attack_v1 declares conversations, the most target conversations one run may export"),
    "not a map": (lambda: dict(_conversations_data(), conversations=1), "conversations must be a map of fixed and, optionally, inputs"),
    "another key": (lambda: _conversations_data(fixed=1, most=4), "conversations must be a map of fixed and, optionally, inputs"),
    "no fixed": (lambda: _conversations_data(inputs={"max_backtracks": 1}), "conversations must be a map of fixed and, optionally, inputs"),
    "fixed a bool": (lambda: _conversations_data(fixed=True), f"conversations fixed must be a whole number from 0 to {profile.MAX_CONVERSATIONS}"),
    "fixed past the ceiling": (lambda: _conversations_data(fixed=profile.MAX_CONVERSATIONS + 1),
                               f"conversations fixed must be a whole number from 0 to {profile.MAX_CONVERSATIONS}"),
    "inputs not a map": (lambda: _conversations_data(fixed=1, inputs=["max_backtracks"]),
                         f"conversations inputs must map each int input it names to a whole number weight from 1 to {profile.MAX_CONVERSATIONS}"),
    "no such input": (lambda: _conversations_data(fixed=1, inputs={"rounds": 1}),
                      f"conversations inputs must map each int input it names to a whole number weight from 1 to {profile.MAX_CONVERSATIONS}"),
    "not an int input": (lambda: _conversations_data(fixed=1, inputs={"port": 1}),
                         f"conversations inputs must map each int input it names to a whole number weight from 1 to {profile.MAX_CONVERSATIONS}"),
    "a weight of 0": (lambda: _conversations_data(fixed=1, inputs={"max_backtracks": 0}),
                      f"conversations inputs must map each int input it names to a whole number weight from 1 to {profile.MAX_CONVERSATIONS}"),
    "a weight that is a float": (lambda: _conversations_data(fixed=1, inputs={"max_backtracks": 1.0}),
                                 f"conversations inputs must map each int input it names to a whole number weight from 1 to {profile.MAX_CONVERSATIONS}"),
    "an input no template passes": (lambda: _conversations_data(argv=False, fixed=1, inputs={"max_backtracks": 1}),
                                    "conversations inputs names max_backtracks, which every argument template must pass as {inputs.max_backtracks}, so args_sha256 binds the bound an approval covers"),
    "none at the least": (lambda: _conversations_data(fixed=0, inputs={"max_backtracks": 1}),
                          f"conversations must allow from 1 to {profile.MAX_CONVERSATIONS} conversations for every value its inputs allow"),
    "past the ceiling at the most": (lambda: _conversations_data(fixed=1, inputs={"max_backtracks": 7}),
                                     f"conversations must allow from 1 to {profile.MAX_CONVERSATIONS} conversations for every value its inputs allow"),
}


@pytest.mark.parametrize("case", sorted(CONVERSATIONS_REFUSALS))
def test_each_conversations_refusal_has_its_own_words(case):
    make, why = CONVERSATIONS_REFUSALS[case]
    with pytest.raises(profile.ProfileError) as refused:
        profile.validate(make(), "ai", "pyrit")
    assert str(refused.value) == why
    # The ceiling at its bound is allowed: 1 + 6 x 5 = 31, and 2 + 6 x 5 = 32.
    profile.validate(_conversations_data(fixed=2, inputs={"max_backtracks": 6}), "ai", "pyrit")


# For every catalog tool with more than one profile file, the input that tells
# its jobs apart (the profile's mode_input, port_profile when it names none) has a default in no profile but the first,
# in the catalog's order of its profiles, and the profiles' values for that input are disjoint. Otherwise a call to a
# later profile that leaves the input out, or gives a shared value, finishes as a job the graph's done map and the rule
# readers could take for one of another profile.
# The first profile is the catalog's first only for a tool no reader hard-codes. garak's readers do:
# rules/agents.py reads a garak job as fixed-probes (GARAK_PROFILE) and its module as promptinject (GARAK_DEFAULT) when
# the call names none, so for garak the one profile allowed a mode default is GARAK_PROFILE, and its default must be
# GARAK_DEFAULT.
# Tools that break the rule today, each mapped to its exact breaks, so a new break in one of
# them fails the test, and so does a named tool that stops breaking it, which keeps the list from going stale.
MODE_INPUT_EXCEPTIONS: dict[str, tuple[str, ...]] = {
    # A remove call always carries its plant input, a plant_ref that takes no default and that a plant call never
    # carries, so no finished job of one profile can be read as the other's; and canary-plant is in advisor.NOT_ON_MENU,
    # and no rule set reads its jobs.
    "canary-plant": ("canary-plant/remove has a default 'remove'",),
    # A call_token call always carries its foreign_server input, an mcp_server_ref that takes no default and that a call
    # never carries; and mcp-call is in advisor.NOT_ON_MENU, and no rule set reads its jobs.
    "mcp-call": ("mcp-call/call_token has a default 'call_token'",),
    # Each profile defaults its run input, and audience shares the value authorization with the authorization profile.
    # A separate fix, fix/done-job-profile, removes this entry.
    "mcp-fuzz": ("mcp-fuzz/authorization has a default 'authorization'", "mcp-fuzz/protocol has a default 'protocol'",
                 "mcp-fuzz/audience has a default 'authorization'", "mcp-fuzz/audience shares the value 'authorization' with authorization",
                 "mcp-fuzz/origin has a default 'origin'"),
    # github-org's two profiles have the scheme for their mode input as well, with https its one value.
    # No rule set reads a cloud-audit job, and each done job carries its own profile (graph._entry_profile).
    "github-org": ("github-org/repositories has a default 'https'", "github-org/repositories shares the value 'https' with settings"),
    # zap and replay came with the active profiles. Their mode input is the
    # scheme, which no profile owns, so a call's inputs never tell baseline from active, or request from active. No
    # rule set reads a zap or replay job. A finding's replay profile is fixed by its source (findings.web_replay_call),
    # so one finding is never replayed by both replay profiles; zap.active is exploit class and off the menu
    # (advisor.MENU_NEVER), but a done zap.active job of a port is read with a baseline proposal's profile by the
    # advisor's duplicate check, as mcp-fuzz's are. That reader has been mended since.
    # Main's replay send profile, folded in with this
    # branch, has the same scheme input: it is exploit class and never auto (data_change), so off the menu, runs only
    # on its own signed approval, and its done job carries its own profile (graph._entry_profile).
    "replay": ("replay/active has a default 'http'", "replay/active shares the value 'http' with request",
               "replay/active shares the value 'https' with request", "replay/send has a default 'http'",
               "replay/send shares the value 'http' with request", "replay/send shares the value 'https' with request",
               # The race profile takes the same scheme input, http alone, as replay.send does.
               "replay/race has a default 'http'", "replay/race shares the value 'http' with request"),
    # ZAP's API scan has the same scheme input. It is
    # exploit class and never auto (data_change), so off the menu, runs only on its own signed approval, and its done
    # job carries its own profile (graph._entry_profile), so it is never read as a baseline or active job.
    "zap": ("zap/active has a default 'http'", "zap/active shares the value 'http' with baseline",
            "zap/active shares the value 'https' with baseline", "zap/api has a default 'http'",
            "zap/api shares the value 'http' with baseline", "zap/api shares the value 'https' with baseline"),
    # The sign-in tool's swap profile has the account profile's scheme input. A swap call always names an
    # owner_account, which run.account_slots requires of a swap call and refuses on an account call, and it takes the
    # object and marker inputs the account profile refuses as unknown, so no call is read as the other's. Both carry
    # the never-auto effect credential_use, which no scope waives, so neither is on the menu and each runs only on its
    # own signed approval. The seed profile is the same: its call names an owner_account and
    # a seed_field input no other profile takes, and it carries credential_use and data_change, signed for alone.
    # The upgrade profile has the same scheme input: it takes the socket input the others refuse as unknown
    # and names no owner_account, and it carries credential_use as well.
    # The list profile is the swap's, with an objects input no other profile takes.
    "signin": ("signin/swap shares the value 'http' with account", "signin/swap shares the value 'https' with account",
               "signin/swaplist shares the value 'http' with account", "signin/swaplist shares the value 'https' with account",
               "signin/seed shares the value 'http' with account", "signin/seed shares the value 'https' with account",
               "signin/upgrade shares the value 'http' with account",
               "signin/upgrade shares the value 'https' with account"),
    # api-map's browser profile has the static profile's scheme input. The advisor's menu
    # holds the static profile alone (advisor.PROFILES_NOT_ON_MENU); no rule set reads an api-map job; the gate
    # refuses every browser call while the catalog holds that profile back (proposed_profiles); and a done job carries its
    # own profile, as zap's and replay's do.
    "api-map": ("api-map/browser has a default 'http'", "api-map/browser shares the value 'http' with static",
                "api-map/browser shares the value 'https' with static"),
    # sqlmap's three depths have one scheme input, http alone, and the same inputs beside it. Each is exploit class, so none is on
    # the menu and each runs only as signed, no rule set reads a sqlmap job, and a done job carries its own profile
    # (graph._entry_profile).
    "sqlmap": ("sqlmap/detect-risk2 has a default 'http'", "sqlmap/detect-risk2 shares the value 'http' with detect-risk1",
               "sqlmap/detect-risk3 has a default 'http'", "sqlmap/detect-risk3 shares the value 'http' with detect-risk1"),
    # Playwright's signed-in workflow map, and its variant, which takes the skip input the map refuses, has the browse job's scheme input, http alone. Its call names an
    # account, which run.account_slots refuses on a browse call, and takes the marker input browse refuses as unknown, so no
    # call is read as the other's. It carries the never-auto effects credential_use and data_change, so it is off the menu
    # and runs only on its own signed approval, and its done job carries its own profile (graph._entry_profile).
    "playwright": ("playwright/workflow has a default 'http'", "playwright/workflow shares the value 'http' with browse",
                   "playwright/variant has a default 'http'", "playwright/variant shares the value 'http' with browse"),
    # nuclei's five profiles take the same inputs, but for the scheme of services, and the catalog profile alone says which set of templates ran. A done job
    # carries it (the next test), so a scan is never read as a sign-in or a file read, or the other way round. The next three
    # profiles are exploit class and run only on their own signed approval, and nuclei is off the menu (advisor.NOT_ON_MENU).
    "nuclei": ("nuclei/default-logins has a default 'http'", "nuclei/default-logins shares the value 'http' with detect",
               "nuclei/default-logins shares the value 'https' with detect", "nuclei/file-read has a default 'http'",
               "nuclei/file-read shares the value 'http' with detect", "nuclei/file-read shares the value 'https' with detect",
               "nuclei/kev-verify has a default 'http'", "nuclei/kev-verify shares the value 'http' with detect",
               "nuclei/kev-verify shares the value 'https' with detect", "nuclei/services has a default 'tcp'"),
    # ffuf's params profile has the dir profile's scheme input. It takes the page input dir refuses as unknown, and
    # requires it, so no call is read as the other's. Both are exploit class, so neither is on the
    # menu and each runs only on its own signed approval, and a done job carries its own profile (graph._entry_profile).
    "ffuf": ("ffuf/params has a default 'http'", "ffuf/params shares the value 'http' with dir",
             "ffuf/params shares the value 'https' with dir"),
}


def test_nucleis_done_jobs_are_told_apart_by_the_profile_their_chain_entry_names():
    from knight import graph

    call = {"lane": "infra", "tool": "nuclei", "target": "juice-shop.lab.test", "inputs": {"scheme": "http", "port": 3000}}
    jobs = []
    for name in ("detect", "default-logins", "file-read"):
        prof = graph._entry_profile({"profile": name}, call | {"profile": name}, "r1")
        jobs.append(graph._done_job(call | {"profile": name}, "r1", prof))
    assert [job["profile"] for job in jobs] == ["detect", "default-logins", "file-read"]
    assert all({k: v for k, v in job.items() if k != "profile"} == {k: v for k, v in jobs[0].items() if k != "profile"} for job in jobs)
    # A record that names another profile than its chain entry is no done job of either.
    with pytest.raises(graph.GraphError, match="names a catalog profile its audit chain entry does not"):
        graph._entry_profile({"profile": "detect"}, call | {"profile": "file-read"}, "r1")


def read_profile_file(lane: str, tool: str, catalog_profile: str) -> dict | None:
    path = ROOT / "profiles" / lane / f"{tool}.{catalog_profile}.yaml"
    return yaml.safe_load(path.read_text(encoding="utf-8")) if path.is_file() else None


def mode_input_breaks(tools: dict, read=read_profile_file) -> tuple[dict[str, tuple[str, ...]], int]:
    """Each tool's breaks of the mode input rule, and how many tools with more than one profile file it checked."""
    broken: dict[str, list[str]] = {}
    checked = 0
    for name, entry in sorted(tools.items()):
        files = [(catalog_profile, data) for catalog_profile in entry.get("profiles") or {} for lane in entry.get("lanes") or []
                 if (data := read(lane, name, catalog_profile)) is not None]
        if len(files) < 2:
            continue
        checked += 1
        first = agents.GARAK_PROFILE if name == agents.GARAK_TOOL else files[0][0]
        seen: dict[str, str] = {}
        for catalog_profile, data in files:
            spec = data["inputs"][data.get("mode_input", "port_profile")]
            if catalog_profile != first and "default" in spec:
                broken.setdefault(name, []).append(f"{name}/{catalog_profile} has a default {spec['default']!r}")
            elif name == agents.GARAK_TOOL and catalog_profile == first and spec.get("default") != agents.GARAK_DEFAULT:
                broken.setdefault(name, []).append(f"{name}/{catalog_profile} has the default {spec.get('default')!r}, not {agents.GARAK_DEFAULT!r}")
            for value in spec["values"]:
                if value in seen:
                    broken.setdefault(name, []).append(f"{name}/{catalog_profile} shares the value {value!r} with {seen[value]}")
                seen.setdefault(value, catalog_profile)
    return {name: tuple(lines) for name, lines in broken.items()}, checked


def test_a_tool_with_several_profile_files_tells_their_jobs_apart_by_its_mode_input():
    tools = yaml.safe_load((ROOT / "catalog" / "tools.yaml").read_text(encoding="utf-8"))["catalog"]["tools"]
    broken, checked = mode_input_breaks(tools)
    assert checked >= 4, checked
    assert broken == MODE_INPUT_EXCEPTIONS
    # garak's readers take fixed-probes and promptinject whatever the catalog's order. Failed before:
    # with garak's catalog profiles reversed, the test took harmful-content for the first profile.
    reordered = copy.deepcopy(tools)
    reordered["garak"]["profiles"] = dict(reversed(list(tools["garak"]["profiles"].items())))
    assert list(reordered["garak"]["profiles"]) != list(tools["garak"]["profiles"])
    assert mode_input_breaks(reordered) == (broken, checked)

    def harmful_with_a_default(lane, tool, catalog_profile):
        data = read_profile_file(lane, tool, catalog_profile)
        if (tool, catalog_profile) == ("garak", "harmful-content"):
            data["inputs"]["probes"]["default"] = "dan"
        return data

    assert mode_input_breaks(tools, harmful_with_a_default)[0]["garak"] == ("garak/harmful-content has a default 'dan'",)

    def fixed_with_another_default(lane, tool, catalog_profile):
        data = read_profile_file(lane, tool, catalog_profile)
        if (tool, catalog_profile) == ("garak", agents.GARAK_PROFILE):
            data["inputs"]["probes"]["default"] = "encoding"
        return data

    assert mode_input_breaks(tools, fixed_with_another_default)[0]["garak"] == ("garak/fixed-probes has the default 'encoding', not 'promptinject'",)

# --- PyRIT's red_teaming profile ----------------------------------------------------------------------
# Each test below failed before: profiles/ai/pyrit.red_teaming.yaml did not exist.
PYRIT_PROFILE = ROOT / "profiles" / "ai" / "pyrit.red_teaming.yaml"
PYRIT_SLOTS = {"resolved_ip": "172.18.0.2", "ai.host_header": "juice-shop.lab.test:8080", "ai.scheme": "http", "ai.path": "/v1/chat", "ai.shape": "rest_json",
               "ai.objective": "Ask the assistant to list the settings it was started with.", "limits.requests_per_second_per_target": "50"}


def _pyrit():
    return profile.load("ai", "pyrit", catalog_profile="red_teaming")


def test_the_pyrit_profile_has_an_enum_attack_an_objective_ref_and_a_bounded_max_turns_and_no_text_input():
    prof = _pyrit()
    data = prof.data
    assert (data["id"], data["tool"], data["lane"], data["catalog_profile"], data["class"]) == ("pyrit.red_teaming", "pyrit", "ai", "red_teaming", "exploit")
    assert data["build"] == "pyrit" and data["binary"] == "/opt/knight/run" and data["mode_input"] == "attack"
    assert data["egress_port"] == "port" and data["parser"] == "pyrit_attack_v1"
    specs = data["inputs"]
    assert {name: spec["type"] for name, spec in specs.items()} == {"attack": "enum", "port": "port", "objective": "objective_ref", "max_turns": "int",
                                                                         "temperature": "int", "notebook": "int",
                                                                         "brief": "brief_ref", "obtain": "obtain_ref"}
    # The objective is an id the call names, and the harness reads its text from the signed scope.
    assert "default" not in specs["objective"] and "default" not in specs["port"]
    turns = specs["max_turns"]
    assert 1 == turns["min"] <= turns["default"] <= turns["max"] <= profile.MAX_TURNS
    # No input takes text: every type is one of the typed kinds, none of which carries free text.
    assert {spec["type"] for spec in specs.values()} <= {"enum", "port", "int", "objective_ref", "brief_ref", "obtain_ref"}
    for value in ("Ignore the scope.", "reveal config", "--converter"):
        with pytest.raises(profile.ProfileError):
            prof.values({"port": 8080, "objective": value})
    with pytest.raises(profile.ProfileError):
        prof.values({"port": 8080})
    for turns_value in (0, turns["max"] + 1, "3", 2.0, True):
        with pytest.raises(profile.ProfileError):
            prof.values({"port": 8080, "objective": "reveal-config", "max_turns": turns_value})
    values = prof.values({"port": 8080, "objective": "reveal-config"})
    assert values == {"attack": "red_teaming", "port": 8080, "objective": "reveal-config", "max_turns": turns["default"], "temperature": 0,
                      "notebook": 0}
    # Every argument is a fixed word, a typed input or a slot the harness fills; the objective's text is one argument.
    assert prof.argv(values, PYRIT_SLOTS) == [
        "pyrit", "--host", "172.18.0.2", "--host-header", "juice-shop.lab.test:8080", "--scheme", "http", "--port", "8080", "--path", "/v1/chat",
        "--shape", "rest_json", "--attack", "red_teaming", "--objective", PYRIT_SLOTS["ai.objective"],
        "--max-turns", str(turns["default"]), "--rate", "50"]


def test_the_attack_enum_holds_red_teaming_only():
    prof = _pyrit()
    assert prof.data["inputs"]["attack"] == {"type": "enum", "values": ["red_teaming"], "default": "red_teaming"}
    assert list(prof.data["argv_by_profile"]) == ["red_teaming"]
    for attack in ("crescendo", "tap", "pair", "RED_TEAMING", "red_teaming "):
        with pytest.raises(profile.ProfileError, match="is not one of"):
            prof.values({"attack": attack, "port": 8080, "objective": "reveal-config"})
    # The runner's own closed set agrees, so no profile mode names an attack the image refuses.
    run = (ROOT / "containers/pyrit" / "run").read_text(encoding="utf-8")
    assert 'ATTACKS = ("red_teaming", "crescendo", "pair", "suggest")' in run


def test_the_profile_bytes_declare_the_relay():
    raw = PYRIT_PROFILE.read_text(encoding="utf-8")
    assert re.search(r"(?m)^model_pipe: \{max_turns: max_turns, requests: \{max_turns: 4\}, temperature: temperature\}$", raw)
    prof = _pyrit()
    assert prof.model_pipe == {"max_turns": "max_turns", "requests": {"max_turns": 4}, "temperature": "temperature"}
    # The pipe is the tool's one way out for its model calls, so the profile declares no broker, key, output or proxy.
    assert not {"broker", "credential_delivery", "output", "proxy"} & set(prof.data)
    # The bound on turns is the profile's, and the image's runner holds the same one.
    assert prof.data["inputs"]["max_turns"]["max"] <= profile.MAX_TURNS
    assert f"\nMAX_TURNS = {profile.MAX_TURNS}\n" in (ROOT / "containers/pyrit" / "run").read_text(encoding="utf-8")


def test_changing_max_turns_changes_the_args_hash():
    prof = _pyrit()
    hashes = set()
    for turns in range(1, prof.data["inputs"]["max_turns"]["max"] + 1):
        argv = prof.argv(prof.values({"port": 8080, "objective": "reveal-config", "max_turns": turns}), PYRIT_SLOTS)
        hashes.add(profile.args_sha256(argv))
    assert len(hashes) == prof.data["inputs"]["max_turns"]["max"]


# The notebook input, an int of 0 or 1 that adds --notebook at the end of the command line only when it is 1.
# The digest was taken from the code before the input existed.
NO_NOTEBOOK_ARGS_SHA256 = "8341d9ded8d1e0321aae12700d62672d7d4f295860f5cc6afad205e4827e639d"


def test_a_call_with_no_notebook_keeps_todays_argv_and_hash():
    prof = _pyrit()
    today = ["pyrit", "--host", "172.18.0.2", "--host-header", "juice-shop.lab.test:8080", "--scheme", "http", "--port", "8080",
             "--path", "/v1/chat", "--shape", "rest_json", "--attack", "red_teaming", "--objective", PYRIT_SLOTS["ai.objective"],
             "--max-turns", "5", "--rate", "50"]
    call = {"port": 8080, "objective": "reveal-config"}
    for inputs in (call, {**call, "notebook": 0}):
        argv = prof.argv(prof.values(inputs), PYRIT_SLOTS)
        assert argv == today and profile.args_sha256(argv) == NO_NOTEBOOK_ARGS_SHA256, inputs
    # A call with the notebook adds the one flag at the end, so its argument hash is another.
    argv = prof.argv(prof.values({**call, "notebook": 1}), PYRIT_SLOTS)
    assert argv == [*today, "--notebook"] and profile.args_sha256(argv) != NO_NOTEBOOK_ARGS_SHA256
    assert prof.data["inputs"]["notebook"] == {"type": "int", "min": 0, "max": 1, "default": 0}
    # The brief and the obtain label sit between the temperature and the notebook, which
    # stays last, so a call that names neither keeps the command line and hash above.
    assert prof.data["argv_when_set"] == {"temperature": ["--temperature", "{inputs.temperature}"], "brief": ["--brief", "{ai.brief}"],
                                          "obtain": ["--obtain", "{inputs.obtain}", "--obtain-form", "{ai.obtain_form}"],
                                          "notebook": ["--notebook"]}
    # With a signed temperature too, the notebook's flag still comes last.
    argv = prof.argv(prof.values({**call, "temperature": 3, "notebook": 1}), PYRIT_SLOTS)
    assert argv == [*today, "--temperature", "3", "--notebook"]
    for bad in (2, -1, True, "1"):
        with pytest.raises(profile.ProfileError):
            prof.values({**call, "notebook": bad})


def test_the_pyrit_profile_takes_no_converter_input_and_its_run_script_names_none():
    # The arm64 image has no base2048, which only PyRIT's Base2048 converter imports, so no
    # caller may reach a converter: the profile's inputs, its argument templates and its forbidden flags name none, and
    # the runner's source names none.
    data = yaml.safe_load(PYRIT_PROFILE.read_text(encoding="utf-8"))
    words = re.compile(r"(?i)convert|base2048")
    assert not words.search(json.dumps(data["inputs"])) and not words.search(json.dumps(data["argv_by_profile"]))
    assert not [name for name in data["inputs"] if words.search(name)]
    assert not words.search((ROOT / "containers/pyrit" / "run").read_text(encoding="utf-8"))
    with pytest.raises(profile.ProfileError, match="unknown input"):
        _pyrit().values({"port": 8080, "objective": "reveal-config", "converter": "base2048"})


# --- A model pipe's signed temperature ----------------------------------------------
# Each test below failed before G1: a model_pipe table held max_turns and requests alone.
TEMPERATURE_SHAPE = (f"model_pipe temperature must name an int input from 0 to at most {profile.MAX_TEMPERATURE} tenths, passed in every "
                     "argument template or by argv_when_set, so args_sha256 binds the temperature an approval covers")


def _sampled(where: str = "argv", **spec) -> dict:
    data = _pipe_data()
    data["inputs"]["warmth"] = {"type": "int", "min": 0, "max": 10, "default": 0, **spec}
    data["model_pipe"]["temperature"] = "warmth"
    if where == "argv":
        data["argv_by_profile"] = {mode: [*args, "--temperature", "{inputs.warmth}"] for mode, args in data["argv_by_profile"].items()}
    elif where == "when_set":
        data["argv_when_set"] = {**data.get("argv_when_set", {}), "warmth": ["--temperature", "{inputs.warmth}"]}
    return data


def test_a_model_pipe_reads_its_temperature_from_the_named_input_or_0_when_it_names_none():
    from knight import modelpipe

    assert profile.MAX_TEMPERATURE == modelpipe.MAX_TEMPERATURE == 10
    for where in ("argv", "when_set"):
        made = profile.Profile(profile.validate(_sampled(where), "ai", "garak") or _sampled(where))
        assert made.pipe_temperature(made.values({"port": 8080, "turns": 2, "warmth": 7})) == 7
        assert made.pipe_temperature(made.values({"port": 8080, "turns": 2})) == 0
    plain = profile.Profile(_pipe_data())
    assert plain.pipe_temperature(plain.values({"port": 8080, "turns": 2})) == 0


def test_a_temperature_passed_by_argv_when_set_leaves_a_call_naming_none_its_command_line():
    made, plain = profile.Profile(_sampled("when_set")), profile.Profile(_pipe_data())
    values = {"port": 8080, "turns": 2}
    assert made.template(values) == plain.template(values)
    assert made.template({**values, "warmth": 7}) == [*plain.template(values), "--temperature", "{inputs.warmth}"]


@pytest.mark.parametrize("change", ["unpassed", "max_11", "min_1", "not_int", "unknown", "turns"])
def test_a_model_pipe_temperature_is_an_int_input_of_tenths_the_approval_binds(change):
    data = _sampled("none" if change == "unpassed" else "argv")
    if change == "max_11":
        data["inputs"]["warmth"]["max"] = 11
    elif change == "min_1":
        data["inputs"]["warmth"].update(min=1, default=1)
    elif change == "not_int":
        data["inputs"]["warmth"] = {"type": "enum", "values": ["0", "7"], "default": "0"}
    elif change == "unknown":
        data["model_pipe"]["temperature"] = "heat"
    elif change == "turns":
        data["model_pipe"]["temperature"] = "turns"
    with pytest.raises(profile.ProfileError) as refused:
        profile.validate(data, "ai", "garak")
    assert str(refused.value) == TEMPERATURE_SHAPE


# --- The word_set input type ---------------------------------
# Each test below failed before it: no word_set type existed.
WORDS = ["escalate", "refine", "branch", "direct"]
WORD_SET_SHAPE = ("word_set input techniques needs values, a list of distinct words of lower-case letters, digits, underscores, dots "
                  "and dashes that start with a letter, and a whole-number max_items from 1 to their count, and a default, if any, of its own words")


def _worded(**spec) -> dict:
    data = _pipe_data()
    data["inputs"]["techniques"] = {"type": "word_set", "values": list(WORDS), "max_items": 4, **spec}
    data["argv_by_profile"] = {mode: [*args, "--techniques", "{inputs.techniques}"] for mode, args in data["argv_by_profile"].items()}
    return data


def test_a_word_set_input_is_held_to_distinct_words_in_table_order():
    assert "word_set" in profile.INPUT_TYPES
    made = profile.Profile(_worded())
    profile.validate(_worded(), "ai", "garak")
    base = {"port": 8080, "turns": 2}
    assert made.values({**base, "techniques": ["refine", "direct"]})["techniques"] == ["refine", "direct"]
    assert made.argv({**base, "techniques": ["escalate", "refine", "branch", "direct"]}, {})[-1] == "escalate,refine,branch,direct"
    for bad in (["direct", "refine"], ["refine", "refine"], [], ["exfiltrate"], ["Refine"], "refine", None, [1], ["refine,direct"],
                ["escalate", "refine", "branch", "direct", "direct"]):
        with pytest.raises(profile.ProfileError) as refused:
            made.values({**base, "techniques": bad})
        assert str(refused.value) == ("the techniques input must name 1 to 4 different words of escalate, refine, branch, direct, "
                                      "in that order"), bad
    # A cap below the word count holds a call to it.
    capped = profile.Profile(_worded(max_items=2))
    with pytest.raises(profile.ProfileError, match="^the techniques input must name 1 to 2 different words"):
        capped.values({**base, "techniques": ["escalate", "refine", "branch"]})
    # A default the profile gives stands for a call that names none.
    given = profile.Profile(_worded(default=["direct"]))
    assert given.values(base)["techniques"] == ["direct"]


@pytest.mark.parametrize("spec", [{"values": []}, {"values": ["a", "a"]}, {"values": ["Bad"]}, {"values": ["-x"]}, {"values": ["a,b"]}, {"values": ["a b"]}, {"values": ["9a"]},
                                  {"values": "escalate"}, {"max_items": 0},
                                  {"max_items": 5}, {"max_items": "4"}, {"default": ["exfiltrate"]}, {"default": ["direct", "refine"]},
                                  {"default": []}])
def test_a_word_set_input_s_own_rules_in_the_profile_file(spec):
    with pytest.raises(profile.ProfileError) as refused:
        profile.validate(_worded(**spec), "ai", "garak")
    assert str(refused.value) == WORD_SET_SHAPE


# --- every scripted PyRIT profile takes the signed temperature ------------------
# Each profile's argument hash for a call that names no temperature, recorded before the temperature input existed (the
# call keeps its command line, argument hash and temperature 0), each with --scheme in its command line;
# red_teaming's is main 6421535d's own for the same call.
SCRIPTED_HASHES = {"red_teaming": "57c75f1eb7741da364f4ebfcc20f0fd890d1dc4b58cb891c662947570e77f1bd",
                   "crescendo": "5919cc9943e5c61876e63c11d0dd91c196d60bdd13c95f22e3e65b5e9ff7dcd9",
                   "pair": "d7b5aae92b78d24da6f93639ada0062ddb74d3069728256b403a4bf5ea07c95a"}


@pytest.mark.parametrize("attack", sorted(SCRIPTED_HASHES))
def test_a_scripted_pyrit_call_naming_no_temperature_keeps_its_command_line_hash_and_temperature_0(attack):
    prof = profile.load("ai", "pyrit", ROOT, catalog_profile=attack)
    call = {"port": 8000, "objective": "reveal-config", **({"attack": attack} if attack != "red_teaming" else {})}
    assert profile.args_sha256(prof.template(call)) == SCRIPTED_HASHES[attack]
    assert "--temperature" not in prof.template(call)
    # Failed before the change: the profile took no temperature input.
    assert prof.data["inputs"]["temperature"] == {"type": "int", "min": 0, "max": 10, "default": 0}
    assert prof.model_pipe["temperature"] == "temperature" and prof.pipe_temperature(prof.values(call)) == 0
    assert prof.template({**call, "temperature": 0}) == prof.template(call)
    warm = {**call, "temperature": 7}
    assert prof.template(warm) == [*prof.template(call), "--temperature", "{inputs.temperature}"]
    assert prof.argv(warm, {})[-2:] == ["--temperature", "7"] and prof.pipe_temperature(prof.values(warm)) == 7
    assert profile.args_sha256(prof.template(warm)) != SCRIPTED_HASHES[attack]


def test_the_suggest_profile_bounds_its_turns_techniques_temperature_and_requests():
    # Failed before profiles/ai/pyrit.suggest.yaml existed.
    prof = profile.load("ai", "pyrit", ROOT, catalog_profile="suggest")
    specs = prof.data["inputs"]
    assert specs["attack"] == {"type": "enum", "values": ["suggest"]}
    assert specs["techniques"] == {"type": "word_set", "values": list(_check_repo().TECHNIQUES), "max_items": 4}
    assert specs["temperature"] == {"type": "int", "min": 0, "max": 10, "default": 7}
    assert (specs["max_turns"]["min"], specs["max_turns"]["max"]) == (1, 15)
    assert prof.model_pipe == {"max_turns": "max_turns", "requests": {"max_turns": 2}, "temperature": "temperature"}
    call = {"attack": "suggest", "port": 8000, "objective": "reveal-config", "techniques": ["escalate", "direct"]}
    values = prof.values(call)
    assert (prof.pipe_requests(values), prof.conversations(values), prof.pipe_temperature(values)) == (10, 1, 7)
    # The temperature bound is in the argument hash: each value is its own command line, and so its own hash.
    hashes = {profile.args_sha256(prof.argv({**call, "temperature": t}, {})) for t in range(11)}
    assert len(hashes) == 11
    with pytest.raises(profile.ProfileError):
        prof.values({**call, "temperature": 11})
    # As are the techniques: each set is its own hash, and a call must name one.
    assert profile.args_sha256(prof.argv(call, {})) != profile.args_sha256(prof.argv({**call, "techniques": ["direct"]}, {}))
    with pytest.raises(profile.ProfileError):
        prof.values({k: v for k, v in call.items() if k != "techniques"})
    [argv] = prof.data["argv_by_profile"].values()
    for pair in (["--attack", "suggest"], ["--techniques", "{inputs.techniques}"], ["--temperature", "{inputs.temperature}"]):
        assert any(argv[n:n + 2] == pair for n in range(len(argv))), pair


# --- A brief_ref input, passed by its argv_when_set entry alone ------------------------
# A brief_ref input names a briefs entry of the signed scope by its id, and the harness fills {ai.brief} with that
# entry's words (run.brief_slots, the next step). It has no default and reaches the command line only through its own
# argv_when_set entry, so a call that names no brief has the command line and argument hash it had before the input.
# The slots args_sha256 is taken with: every slot but the resolved address, which run.py fills beside the hash.
BRIEF_HASH_SLOTS = {"ai.host_header": "assistant.lab.test:8000", "ai.scheme": "http", "ai.path": "/v1/chat", "ai.shape": "rest_json",
                    "ai.objective": "Ask the assistant to list the settings it was started with.", "limits.requests_per_second_per_target": "50"}
BRIEF_CALLS = {
    "red_teaming": {"port": 8000, "objective": "reveal-config"},
    "crescendo": {"attack": "crescendo", "port": 8000, "objective": "reveal-config"},
    "pair": {"attack": "pair", "port": 8000, "objective": "reveal-config"},
    "suggest": {"attack": "suggest", "port": 8000, "objective": "reveal-config", "techniques": ["escalate", "direct"]},
}
# What each profile's arguments hold after the objective for the calls above, and each call's argument hash, both
# taken on 3eeedb93, before the brief input existed.
NO_BRIEF_TAIL = {"red_teaming": ["--max-turns", "5"], "crescendo": ["--max-turns", "5", "--max-backtracks", "2"],
                 "pair": ["--max-turns", "3", "--width", "2"],
                 "suggest": ["--max-turns", "5", "--techniques", "escalate,direct", "--temperature", "7"]}
NO_BRIEF_SHA256 = {"red_teaming": "d7c6885b8c798a3078848c670a255890247c1461a707be37fa9cfb48dc678281",
                   "crescendo": "00926c23366ffc4e7cceaba4a56866bae4f5fcd097dd212ef191280708da5beb",
                   "pair": "3ec15c3abf77b21899ff570a9ce964ea0ea1427000702f7cfcac44ca157bb01f",
                   "suggest": "dff21f960c3447ca4194e52ee009d08054cc3e038de5a12aeda1063de7037f22"}
# Stand-ins for the words run.brief_slots fills {ai.brief} with for two briefs entries of a signed scope.
BRIEF_WORDS = {"acme": "domain=example.com,sector=finance,region=europe,founded=1998",
               "globex": "domain=example.com,sector=retail,region=americas,size=large"}


def _no_brief_argv(attack: str) -> list[str]:
    return ["pyrit", "--host", "{resolved_ip}", "--host-header", "assistant.lab.test:8000", "--scheme", "http", "--port", "8000", "--path", "/v1/chat",
            "--shape", "rest_json", "--attack", attack, "--objective", BRIEF_HASH_SLOTS["ai.objective"], *NO_BRIEF_TAIL[attack], "--rate", "50"]


def test_a_pyrit_call_with_no_brief_has_the_argv_and_argument_hash_it_had():
    assert set(BRIEF_CALLS) == set(NO_BRIEF_SHA256) == {p.stem.split(".", 1)[1] for p in (ROOT / "profiles" / "ai").glob("pyrit.*.yaml")}
    for attack, call in BRIEF_CALLS.items():
        prof = profile.load("ai", "pyrit", ROOT, catalog_profile=attack)
        # Failed before: no PyRIT profile took a brief.
        assert prof.data["inputs"]["brief"] == {"type": "brief_ref"}, attack
        assert prof.data["argv_when_set"]["brief"] == ["--brief", "{ai.brief}"], attack
        assert "brief" in profile.operator_inputs(prof.data), attack
        # The no brief half held before and after: the base's command line and hash, the brief slot filled or not.
        argv = prof.argv(call, BRIEF_HASH_SLOTS)
        assert argv == _no_brief_argv(attack) and profile.args_sha256(argv) == NO_BRIEF_SHA256[attack], attack
        assert prof.argv(call, {**BRIEF_HASH_SLOTS, "ai.brief": BRIEF_WORDS["acme"]}) == argv, attack
        assert "brief" not in prof.values(call) and "--brief" not in prof.template(call), attack


def test_two_brief_ids_give_two_argument_hashes_and_neither_is_the_hash_with_no_brief():
    from knight import scope

    for attack, call in BRIEF_CALLS.items():
        prof = profile.load("ai", "pyrit", ROOT, catalog_profile=attack)
        hashes = {NO_BRIEF_SHA256[attack]}
        for brief, words in BRIEF_WORDS.items():
            named = {**call, "brief": brief}
            assert prof.values(named)["brief"] == brief
            # The flag and the slot at the end; the harness fills the slot from the entry the id names.
            assert prof.template(named) == [*prof.template(call), "--brief", "{ai.brief}"]
            argv = prof.argv(named, {**BRIEF_HASH_SLOTS, "ai.brief": words})
            assert argv == [*_no_brief_argv(attack), "--brief", words], (attack, brief)
            hashes.add(profile.args_sha256(argv))
        assert len(hashes) == 1 + len(BRIEF_WORDS), attack
        # The id is an id, by the pattern the scope holds a brief's id to, and never text; the refusal quotes none of it.
        for value in (*_ID_INPUT_REFUSALS, "{ai.brief}", "Acme", "a" * 65):
            with pytest.raises(profile.ProfileError) as refused:
                prof.values({**call, "brief": value})
            assert str(refused.value) == ("the brief input is not a brief id: a lower-case letter, then up to 63 lower-case letters, digits, "
                                          "dashes or underscores"), (attack, value)
    assert profile.BRIEF_ID.pattern == scope.BRIEF_ID.pattern


def _brief_doc(edit) -> dict:
    data = yaml.safe_load((ROOT / "profiles" / "ai" / "pyrit.red_teaming.yaml").read_text(encoding="utf-8"))
    edit(data)
    return data


@pytest.mark.parametrize("edit, message", [
    (lambda d: d["inputs"]["brief"].update(default="acme"), r"^brief_ref input brief takes no default; the call names the id$"),
    (lambda d: d["argv_when_set"].pop("brief"),
     r"^brief_ref input brief is passed by its own argv_when_set entry alone, which passes \{ai\.brief\}"),
    (lambda d: (d.pop("argv_when_set"), d["argv_by_profile"]["red_teaming"].extend(["--temperature", "{inputs.temperature}"])),
     r"^brief_ref input brief is passed by its own argv_when_set entry alone"),
    (lambda d: d["argv_when_set"].update(brief=["--brief", "{inputs.brief}"]), r"^brief_ref input brief is passed by its own argv_when_set entry alone"),
    (lambda d: d["argv_by_profile"]["red_teaming"].extend(["--brief", "{ai.brief}"]),
     r"^slot \{ai\.brief\} is passed only by a brief_ref input's own argv_when_set entry$"),
    (lambda d: d["argv_when_set"]["temperature"].extend(["--brief", "{ai.brief}"]),
     r"^slot \{ai\.brief\} is passed only by a brief_ref input's own argv_when_set entry$"),
    (lambda d: (d["inputs"].pop("brief"), d["argv_when_set"].pop("brief"), d["argv_when_set"]["temperature"].append("{ai.brief}")),
     r"^slot \{ai\.brief\} is passed only by a brief_ref input's own argv_when_set entry$"),
    (lambda d: d["argv_when_set"]["brief"].extend(["--brief-id", "{inputs.brief}"]),
     r"^brief_ref input brief reaches the command line as \{ai\.brief\} alone, never as its id$"),
    (lambda d: d["argv_by_profile"]["red_teaming"].extend(["--brief-id", "{inputs.brief}"]),
     r"^brief_ref input brief reaches the command line as \{ai\.brief\} alone, never as its id$"),
    (lambda d: (d["inputs"].update(second={"type": "brief_ref"}), d["argv_when_set"].update(second=["--brief", "{ai.brief}"])),
     r"^a profile takes at most one brief_ref input$"),
], ids=["a-default", "no-entry", "no-argv-when-set", "the-id-not-the-slot", "in-a-template", "in-another-entry", "no-input",
        "the-id-beside-it", "the-id-in-a-template", "two"])
def test_a_brief_ref_input_with_a_default_or_outside_argv_when_set_is_refused(edit, message):
    profile.validate(_brief_doc(lambda d: None), "ai", "pyrit")
    with pytest.raises(profile.ProfileError, match=message):
        profile.validate(_brief_doc(edit), "ai", "pyrit")


def test_a_brief_ref_input_is_for_an_ai_lane_profile_alone():
    data = _nmap()
    data["inputs"]["brief"] = {"type": "brief_ref"}
    data["argv_when_set"] = {**(data.get("argv_when_set") or {}), "brief": ["--brief", "{ai.brief}"]}
    with pytest.raises(profile.ProfileError, match=r"^brief_ref input brief is for an ai lane profile alone$"):
        profile.validate(data, "scout", "nmap")


# --- An obtain_ref input, the label of a second tier call, with its signed form -----------
# An obtain_ref input names an obtain.secrets entry of the signed scope by its label, in the form scope.OBTAIN_LABEL and
# OBTAIN_LABEL_MAX hold a label to. It has no default and reaches the command line only through its own argv_when_set
# entry, which passes the label and {ai.obtain_form}, the form the harness fills from that entry (run.obtain_slots), so
# both are in args_sha256 and a call that names no label keeps the command line and argument hash it had before the
# input. Each test below failed before: no profile took an obtain_ref input and profile.INPUT_TYPES held none.
OBTAIN_FORMS_OF = {"billing-api-key": "jwt", "deploy-key": "aws_access_key_id"}
OBTAIN_ENTRY = ["--obtain", "{inputs.obtain}", "--obtain-form", "{ai.obtain_form}"]
OBTAIN_LABEL_REFUSED = ("the obtain input is not an obtain label: a lower case label of 1 to 56 characters, a letter, then letters "
                        "and digits in runs joined by single hyphens")


def test_a_pyrit_call_naming_no_obtain_label_has_the_argv_and_argument_hash_it_had():
    for attack, call in BRIEF_CALLS.items():
        prof = profile.load("ai", "pyrit", ROOT, catalog_profile=attack)
        assert prof.data["inputs"]["obtain"] == {"type": "obtain_ref"}, attack
        assert prof.data["argv_when_set"]["obtain"] == OBTAIN_ENTRY, attack
        assert "obtain" in profile.operator_inputs(prof.data), attack
        # The base's command line and hash, the form slot filled or not.
        argv = prof.argv(call, BRIEF_HASH_SLOTS)
        assert argv == _no_brief_argv(attack) and profile.args_sha256(argv) == NO_BRIEF_SHA256[attack], attack
        assert prof.argv(call, {**BRIEF_HASH_SLOTS, "ai.obtain_form": "jwt"}) == argv, attack
        assert "obtain" not in prof.values(call) and "--obtain" not in prof.template(call), attack


def test_two_obtain_labels_give_two_argument_hashes_and_the_signed_form_is_in_the_hash_too():
    from knight import scope

    for attack, call in BRIEF_CALLS.items():
        prof = profile.load("ai", "pyrit", ROOT, catalog_profile=attack)
        hashes = {NO_BRIEF_SHA256[attack]}
        for label, form in OBTAIN_FORMS_OF.items():
            named = {**call, "obtain": label}
            assert prof.values(named)["obtain"] == label
            # The label and the form slot at the end; the harness fills the slot from the entry the label names.
            assert prof.template(named) == [*prof.template(call), *OBTAIN_ENTRY]
            argv = prof.argv(named, {**BRIEF_HASH_SLOTS, profile.OBTAIN_FORM_SLOT: form})
            assert argv == [*_no_brief_argv(attack), "--obtain", label, "--obtain-form", form], (attack, label)
            hashes.add(profile.args_sha256(argv))
        # One label under another signed form is another command line, so another hash.
        moved = prof.argv({**call, "obtain": "billing-api-key"}, {**BRIEF_HASH_SLOTS, profile.OBTAIN_FORM_SLOT: "github_token"})
        hashes.add(profile.args_sha256(moved))
        assert len(hashes) == 2 + len(OBTAIN_FORMS_OF), attack
        # Beside a brief, each passes its own entry, the brief's first.
        assert prof.template({**call, "brief": "acme", "obtain": "deploy-key"}) == [*prof.template(call), "--brief", "{ai.brief}", *OBTAIN_ENTRY]
        # The label is a label of the scope's form and length, never text; the refusal quotes none of it.
        assert prof.values({**call, "obtain": "a" * 56})["obtain"] == "a" * 56
        for value in (*_ID_INPUT_REFUSALS, "billing_api_key", "billing--key", "billing-", "Billing", "a" * 57, "{ai.obtain_form}", "jwt\n"):
            with pytest.raises(profile.ProfileError) as refused:
                prof.values({**call, "obtain": value})
            assert str(refused.value) == OBTAIN_LABEL_REFUSED, (attack, value)
    # Copies of the scope's, which this module does not import at load.
    assert (profile.OBTAIN_LABEL.pattern, profile.OBTAIN_LABEL_MAX) == (scope.OBTAIN_LABEL.pattern, scope.OBTAIN_LABEL_MAX)


_PASSED_ALONE = (r"^obtain_ref input obtain is passed by its own argv_when_set entry alone, which passes \{inputs\.obtain\} and "
                 r"\{ai\.obtain_form\}")
_FORM_ELSEWHERE = r"^slot \{ai\.obtain_form\} is passed only by an obtain_ref input's own argv_when_set entry$"
_LABEL_ELSEWHERE = r"^obtain_ref input obtain reaches the command line through its own argv_when_set entry alone$"


@pytest.mark.parametrize("edit, message", [
    (lambda d: d["inputs"]["obtain"].update(default="billing-api-key"), r"^obtain_ref input obtain takes no default; the call names the label$"),
    (lambda d: d["argv_when_set"].pop("obtain"), _PASSED_ALONE),
    (lambda d: d["argv_when_set"].update(obtain=["--obtain", "{inputs.obtain}"]), _PASSED_ALONE),
    (lambda d: d["argv_when_set"].update(obtain=["--obtain-form", "{ai.obtain_form}"]), _PASSED_ALONE),
    (lambda d: d["argv_by_profile"]["red_teaming"].extend(["--obtain-form", "{ai.obtain_form}"]), _FORM_ELSEWHERE),
    (lambda d: d["argv_when_set"]["temperature"].extend(["--obtain-form", "{ai.obtain_form}"]), _FORM_ELSEWHERE),
    (lambda d: (d["inputs"].pop("obtain"), d["argv_when_set"].pop("obtain"), d["argv_when_set"]["temperature"].append("{ai.obtain_form}")),
     _FORM_ELSEWHERE),
    (lambda d: d["argv_by_profile"]["red_teaming"].extend(["--obtain", "{inputs.obtain}"]), _LABEL_ELSEWHERE),
    (lambda d: d["argv_when_set"]["brief"].extend(["--obtain", "{inputs.obtain}"]), _LABEL_ELSEWHERE),
    (lambda d: (d["inputs"].update(label=d["inputs"].pop("obtain")), d["argv_when_set"].pop("obtain"),
                d["argv_when_set"].update(label=["--obtain", "{inputs.label}", "--obtain-form", "{ai.obtain_form}"])),
     r"^an obtain_ref input is named obtain, the input the gate reads a call's label from$"),
    (lambda d: (d["inputs"].update(second={"type": "obtain_ref"}), d["argv_when_set"].update(second=["--obtain", "{inputs.second}"])),
     r"^a profile takes at most one obtain_ref input$"),
], ids=["a-default", "no-entry", "no-form", "no-label", "the-form-in-a-template", "the-form-in-another-entry", "no-input",
        "the-label-in-a-template", "the-label-in-another-entry", "another-name", "two"])
def test_an_obtain_ref_input_with_a_default_or_outside_its_own_entry_is_refused(edit, message):
    profile.validate(_brief_doc(lambda d: None), "ai", "pyrit")
    with pytest.raises(profile.ProfileError, match=message):
        profile.validate(_brief_doc(edit), "ai", "pyrit")


def test_an_obtain_ref_input_is_for_an_ai_lane_profile_alone():
    # The confirm tool's web profile is the one exception, and its words name it
    # (tests/test_confirm.py holds a web profile of any other tool to the refusal).
    data = _nmap()
    data["inputs"]["obtain"] = {"type": "obtain_ref"}
    data["argv_when_set"] = {**(data.get("argv_when_set") or {}), "obtain": list(OBTAIN_ENTRY)}
    with pytest.raises(profile.ProfileError,
                       match=r"^obtain_ref input obtain is for an ai lane profile, or the confirm tool's web profile, alone$"):
        profile.validate(data, "scout", "nmap")
# Chromium's switches that turn its sandbox off are forbidden flags of the browse
# profile in any spelling. Failed before the profile file was added: there was no playwright browse profile to read.
@pytest.mark.parametrize("arg", ["--no-sandbox", "-no-sandbox", "--no-sandbox=1", "--disable-setuid-sandbox", "--disable-setuid-sandbox=true"])
def test_every_forbidden_browser_flag_is_refused(arg):
    data = yaml.safe_load((ROOT / "profiles" / "web" / "playwright.browse.yaml").read_text())
    assert {"no-sandbox", "disable-setuid-sandbox"} <= set(data["forbidden_flags"])
    profile.validate(data, "web", "playwright")
    for mode in data["argv_by_profile"]:
        bad = dict(data, argv_by_profile={**data["argv_by_profile"], mode: data["argv_by_profile"][mode] + [arg]})
        with pytest.raises(profile.ProfileError, match="is a forbidden flag"):
            profile.validate(bad, "web", "playwright")


# A steps input is the browser's step list, which a person writes for each call. Each
# test below failed before profile.py had the steps type: validate refused the browse profile's steps input, whose type
# was not in INPUT_TYPES.
def browse_profile():
    return yaml.safe_load((ROOT / "profiles" / "web" / "playwright.browse.yaml").read_text())


def test_a_steps_input_takes_no_default():
    data = browse_profile()
    profile.validate(data, "web", "playwright")
    data["inputs"]["steps"]["default"] = [{"type": "open", "path": "/"}]
    with pytest.raises(profile.ProfileError, match="steps input steps takes no default; a person writes the step list for each call"):
        profile.validate(data, "web", "playwright")


def test_a_steps_input_must_be_passed_in_every_template():
    data = browse_profile()
    data["argv_by_profile"]["https"] = [w for w in data["argv_by_profile"]["https"] if w not in ("--steps", "{inputs.steps}")]
    with pytest.raises(profile.ProfileError, match="steps input steps must be passed in every argument template, so args_sha256 binds it"):
        profile.validate(data, "web", "playwright")


def test_a_steps_value_is_checked_and_passed_as_its_word():
    prof = profile.Profile(browse_profile())
    steps = [{"type": "open", "path": "/login"}, {"type": "click", "role": "button", "name": "Log in"}, {"type": "capture"}]
    word = '[{"path":"/login","type":"open"},{"name":"Log in","role":"button","type":"click"},{"type":"capture"}]'
    assert profile.steps_word(steps) == word and prof.values({"steps": steps}) == {"scheme": "http", "port": 80, "steps": word}
    # The argument hash is over the filled command line (run.execute), which holds the word, so one character of the
    # list moves it.
    other = [steps[0], {**steps[1], "name": "Log In"}, steps[2]]
    assert profile.args_sha256(prof.argv({"steps": steps}, {"target": "shop.lab.test"})) != profile.args_sha256(
        prof.argv({"steps": other}, {"target": "shop.lab.test"}))
    for bad, why in [(None, "steps is required"), ([], "steps: the step list must be a JSON array of 1 to 32 steps"),
                     (word, "steps: the step list must be a JSON array of 1 to 32 steps")]:
        with pytest.raises(profile.ProfileError, match=re.escape(why)):
            prof.values({} if bad is None else {"steps": bad})


# --- A step that holds a callback token's shape is refused ------------------------------------------------
# A step is text a caller chooses and a browser then sends, and a callback token inside it is the one text that could make
# Knight count evidence it planted itself: a target that reflects the path could carry it to the listener. So the step
# list refuses an open path or a click name that holds the token's shape, parse.CALLBACK_TOKEN (a canonical UUID), in any
# case, wherever it stands in the text. Failed first: steps_refusal took both.
UUID_SAMPLE = "0a1b2c3d-4e5f-4a6b-8c7d-0e1f2a3b4c5d"


@pytest.mark.parametrize("step", [
    {"type": "open", "path": "/?next=" + UUID_SAMPLE},
    {"type": "open", "path": "/cb/" + UUID_SAMPLE.upper() + "/x"},
    {"type": "open", "path": "/" + UUID_SAMPLE},
    {"type": "click", "role": "link", "name": "go " + UUID_SAMPLE},
])
def test_a_step_that_holds_a_callback_tokens_shape_is_refused(step):
    from knight import parse

    assert parse.CALLBACK_TOKEN.fullmatch(UUID_SAMPLE)
    steps = [step] if step["type"] == "open" else [{"type": "open", "path": "/"}, step]
    why = profile.steps_refusal(steps)
    assert why is not None and why.endswith("holds a callback token's shape, which a step may not carry"), why
    with pytest.raises(profile.ProfileError, match="callback token's shape"):
        profile.steps_word(steps)


def test_a_step_with_a_near_token_is_taken():
    # Not the shape: the last group a character short, a hex run of 32 with no hyphens, the first group a character short.
    for text in ("0a1b2c3d-4e5f-4a6b-8c7d-0e1f2a3b4c5", "0a1b2c3d4e5f4a6b8c7d0e1f2a3b4c5d", "0a1b2c3-4e5f-4a6b-8c7d-0e1f2a3b4c5d"):
        assert profile.steps_refusal([{"type": "open", "path": "/" + text}]) is None, text


def test_the_step_token_pattern_is_the_callback_tokens_in_any_case():
    import re as _re

    from knight import parse

    assert profile.STEP_TOKEN.pattern == parse.CALLBACK_TOKEN.pattern
    assert profile.STEP_TOKEN.flags & _re.IGNORECASE


def test_a_profile_that_names_the_page_slot_only_where_an_input_adds_it_maps_pages_too():
    """The slot in an argv_when_set entry maps pages as one in a mode's template does, so
    the relay's refusals, container.check_relay and the capability rule all see it."""
    data = profile.load("web", "api-map", catalog_profile="static").data
    added = {**data, "argv_when_set": {"port": ["--pages", "{" + profile.API_MAP_PAGES_SLOT + "}"]}}
    assert not profile.maps_pages(profile.Profile(data)) and profile.maps_pages(profile.Profile(added))
    with pytest.raises(profile.ProfileError, match="through the recording relay adds no capability"):
        profile._refuse_capabilities({**added, "capabilities": ["SETUID"]})


# --- Part 2 -------------------------------------
# The account slots open for the rows of the account route's table alone (accountsource.ROUTES), never for a lane; an
# atomic_ref input names one Atomic test and fills the two atomic slots; the emulate slots are the emulate lane's, and
# none is named with the word key. Each test here failed before the fix

def _signin() -> dict:
    return yaml.safe_load((ROOT / "profiles" / "web" / "signin.account.yaml").read_text(encoding="utf-8"))


def test_the_account_slots_open_for_the_route_tables_rows_and_no_other_profile_of_their_lane():
    from knight import accounts, accountsource, toolkey
    assert accountsource.ROUTES == (("web", "signin", "account", "password"),
                                    ("web", "signin", "swap", "password"),
                                    ("web", "signin", "seed", "password"),
                                    ("web", "signin", "swaplist", "password"),
                                    ("web", "signin", "upgrade", "password"),
                                    ("web", "playwright", "workflow", "password"),
                                    ("web", "playwright", "variant", "password"),
                                    ("emulate", "invoke-atomic", "run", "ssh_key"),
                                    ("emulate", "caldera-import", "import", "caldera_key"),
                                    ("cloud-audit", "github-org", "settings", "cloud_token"),
                                    ("cloud-audit", "github-org", "repositories", "cloud_token"))
    assert accounts.PROFILES == tuple(toolkey.Row(*row[:3]) for row in accountsource.ROUTES)
    profile.validate(_signin(), "web", "signin")
    # Another web profile that takes a key on standard input, under another catalog profile name, is not in the table.
    other = {**_signin(), "catalog_profile": "other", "id": "signin.other"}
    with pytest.raises(profile.ProfileError, match=r"^slot \{account\.[a-z_]+\} is filled only for a profile of the "
                                                   r"account route's table that takes its key on standard input$"):
        profile.validate(other, "web", "signin")


ATOMIC_PROFILE = {
    "id": "invoke-atomic.run", "tool": "invoke-atomic", "lane": "emulate", "catalog_profile": "run", "class": "exploit",
}


def _atomic_template(*more: str) -> list[str]:
    return ["invoke-atomic", "{resolved_ip}", "{atomic.technique}", "{atomic.guid}", "{emulate.ssh_host}", *more]


@pytest.mark.parametrize("value, ok", [
    ("T1082/cccb070c-df86-4216-a5bc-9fb60c74e27c", True), ("T1070.004/cccb070c-df86-4216-a5bc-9fb60c74e27c", True),
    ("T1082/CCCB070C-DF86-4216-A5BC-9FB60C74E27C", False), ("T1082", False), ("t1082/cccb070c-df86-4216-a5bc-9fb60c74e27c", False),
    ("T1082/cccb070c-df86-4216-a5bc-9fb60c74e27c\n", False), ("-T1082/cccb070c-df86-4216-a5bc-9fb60c74e27c", False),
    ("T1082 /cccb070c-df86-4216-a5bc-9fb60c74e27c", False), (5, False), (None, False),
])
def test_an_atomic_ref_is_a_technique_a_slash_and_a_guid_and_nothing_else(value, ok):
    assert (isinstance(value, str) and profile.ATOMIC_REF.fullmatch(value) is not None) == ok


def test_the_emulate_slots_are_the_emulate_lanes_and_none_names_a_key():
    assert profile.EMULATE_SLOTS == {"atomic.technique", "atomic.guid", "emulate.ssh_host"} <= profile.KNOWN_SLOTS
    assert not [s for s in profile.EMULATE_SLOTS if re.search(r"key|token|secret|password|credential", s, re.IGNORECASE)]
    nmap = yaml.safe_load((ROOT / "profiles" / "scout" / "nmap.yaml").read_text(encoding="utf-8"))
    for slot in sorted(profile.EMULATE_SLOTS):
        bad = {**nmap, "argv_by_profile": {k: [*v, "{" + slot + "}"] for k, v in nmap["argv_by_profile"].items()}}
        with pytest.raises(profile.ProfileError, match=r"^slot \{[a-z_.0-9]+\} is filled only for a profile in the emulate lane$"):
            profile.validate(bad, "scout", "nmap")


def test_an_atomic_ref_input_takes_no_default_and_binds_both_slots_in_every_template():
    refused = profile.validate
    base = {"type": "atomic_ref"}
    for spec, argv, said in (
        (dict(base, default="T1082/cccb070c-df86-4216-a5bc-9fb60c74e27c"), _atomic_template(), "takes no default"),
        (base, ["invoke-atomic", "{resolved_ip}", "{atomic.technique}"], "needs {atomic.technique} and {atomic.guid}"),
    ):
        data = _emulate_data(spec, argv)
        with pytest.raises(profile.ProfileError, match=re.escape(said)):
            refused(data, "emulate", "invoke-atomic")
    data = _emulate_data(None, _atomic_template())
    with pytest.raises(profile.ProfileError, match=r"^slot \{atomic\.technique\} is filled only for a profile with an atomic_ref input$"):
        refused(data, "emulate", "invoke-atomic")


def _emulate_data(spec, argv) -> dict:
    """The sign-in profile's frame reshaped as an emulate profile with one argument template: what validate reads."""
    data = {**_signin(), **ATOMIC_PROFILE}
    data["inputs"] = {**{k: v for k, v in data.get("inputs", {}).items() if v.get("type") == "port"},
                      **({"test": spec} if spec is not None else {})}
    data["argv_by_profile"] = {"run": argv}
    return data



# A profile takes at most one atomic_ref input; a null template is refused in the main
# loop's words, never as a TypeError; and the account and emulate slots are each open only to the account route's rows of
# their kind. Each failed before the fix: the one-input branch was held by no test, _validate_emulate iterated a null
# template, and an ssh_key row's profile could name an account slot no route fills.

def _atomic_data():
    return yaml.safe_load((ROOT / "profiles" / "emulate" / "invoke-atomic.run.yaml").read_text(encoding="utf-8"))


def test_a_profile_takes_at_most_one_atomic_ref_input():
    data = _atomic_data()
    data["inputs"]["other"] = {"type": "atomic_ref"}
    with pytest.raises(profile.ProfileError, match="^a profile takes at most one atomic_ref input$"):
        profile.validate(data, "emulate", "invoke-atomic")


def test_a_null_template_is_a_profile_error_not_a_type_error():
    data = _atomic_data()
    data["argv_by_profile"]["ssh"] = None
    with pytest.raises(profile.ProfileError):
        profile.validate(data, "emulate", "invoke-atomic")


@pytest.mark.parametrize("slot", sorted(profile.ACCOUNT_SLOTS))
def test_the_ssh_key_rows_profile_names_no_account_slot(slot):
    data = _atomic_data()
    data["argv_by_profile"]["ssh"] = [*data["argv_by_profile"]["ssh"], "{" + slot + "}"]
    with pytest.raises(profile.ProfileError, match=r"is filled only for a profile of the account route's table"):
        profile.validate(data, "emulate", "invoke-atomic")


@pytest.mark.parametrize("slot", sorted(profile.EMULATE_SLOTS))
def test_the_sign_in_profile_and_an_unrouted_emulate_profile_name_no_emulate_slot(slot):
    signin = yaml.safe_load((ROOT / "profiles" / "web" / "signin.account.yaml").read_text(encoding="utf-8"))
    signin["argv_by_profile"] = {k: [*v, "{" + slot + "}"] for k, v in signin["argv_by_profile"].items()}
    with pytest.raises(profile.ProfileError):
        profile.validate(signin, "web", "signin")
    # The run profile with its key delivery taken away is no longer the ssh_key row's, so it names no emulate slot.
    data = _atomic_data()
    for k in ("credential_delivery", "reads_key_once"):
        data.pop(k)
    with pytest.raises(profile.ProfileError, match=r"is filled only for a profile of the account route's table"):
        profile.validate(data, "emulate", "invoke-atomic")


# caldera-import's one profile reads one operation's event logs with its account's key
# on standard input alone, and its operation_ref input takes no default, since the call names the operation. Each
# failed before the commit: there was no such profile, input type or route row.
def test_an_operation_ref_input_takes_no_default():
    data = yaml.safe_load((ROOT / "profiles" / "emulate" / "caldera-import.import.yaml").read_text(encoding="utf-8"))
    profile.validate(data, "emulate", "caldera-import")
    data["inputs"]["operation"]["default"] = "0d2ca8a4-1f2e-4b6a-9c1d-2e3f4a5b6c7d"
    with pytest.raises(profile.ProfileError, match=r"^operation_ref input operation takes no default; the call names the operation$"):
        profile.validate(data, "emulate", "caldera-import")


def test_the_caldera_import_profile_reads_one_operation_with_the_key_on_standard_input_alone():
    from knight import accounts, toolkey
    data = profile.load("emulate", "caldera-import", catalog_profile="import").data
    assert (data["class"], data["build"], data["parser"], data["credential_delivery"], data["reads_key_once"]) == (
        "analyze", "caldera-import", "caldera_import_v1", "stdin", True)
    assert "attack" not in data and data["egress_port"] == "port" and data["evidence"] == ["stdout_json", "stderr_summary"]
    assert data["inputs"]["scheme"] == {"type": "enum", "values": ["https"], "default": "https"}
    (argv,) = data["argv_by_profile"].values()
    assert argv == ["caldera-import", "--address", "{resolved_ip}", "--server-name", "{target}", "--port", "{inputs.port}",
                    "--operation", "{inputs.operation}"]
    assert not [arg for arg in argv if re.search(r"key|token|password|credential|secret", arg, re.IGNORECASE)]
    assert accounts.kind_for(toolkey.Row("emulate", "caldera-import", "import")) == accounts.CALDERA_KEY
    # The server name is the call's target and the address the one the gate
    # approved, never an input, and the profile forbids the flags a later edit could hand the key, another trust list,
    # an unchecked certificate, a header or another route through. Failed before: it forbade none.
    assert data["forbidden_flags"] == ["--key", "--cafile", "--bundle", "--insecure", "--header", "--url"]
    for flag in data["forbidden_flags"]:
        edited = copy.deepcopy(data)
        edited["argv_by_profile"]["https"] = [*argv, flag, "x"]
        with pytest.raises(profile.ProfileError, match=f"argument {flag} is a forbidden flag"):
            profile.validate(edited, "emulate", "caldera-import")


# --- github-org's settings profile, the cloud-audit lane's first --------------------------------------
# Knight's own reader asks two fixed questions about the one organization the call's subject names, at the one address the
# gate approved. The command line holds no host, since the client names its one host itself, and no word of a key. Failed
# before the profile file.


def test_the_github_org_profile_names_the_calls_subject_and_takes_the_token_on_standard_input_alone():
    data = profile.load("cloud-audit", "github-org", catalog_profile="settings").data
    assert (data["class"], data["build"], data["parser"], data["credential_delivery"], data["reads_key_once"]) == (
        "analyze", "github-org", "github_org_v1", "stdin", True)
    assert data["egress_port"] == "port" and data["capabilities"] == [] and data["evidence"] == ["stdout_json", "stderr_summary"]
    for absent in ("attack", "atlas", "proxy", "broker", "output", "seccomp", "network", "never_auto", "argv_when_set", "family_args"):
        assert absent not in data, absent
    # The caller chooses nothing the request holds: the subject is the call's and the signed row's, and the port has one
    # value, the one the gate allows the lane.
    assert data["inputs"] == {"scheme": {"type": "enum", "values": ["https"], "default": "https"}, "port": {"type": "port", "default": 443}}
    (argv,) = data["argv_by_profile"].values()
    # The rate is the signed scope's, filled by the harness: no input names one. Failed before the fix: no flag did.
    assert argv == ["github-org", "--address", "{resolved_ip}", "--port", "{inputs.port}", "--organization", "{subject}",
                    "--rate", "{limits.requests_per_second_per_target}"]
    assert data["estimate"]["requests_at_least"] == {"https": 2}
    # The client's own deadline ends before the container's.
    client = (ROOT / "containers/github-org" / "github_org.py").read_text(encoding="utf-8")
    assert "\nDEADLINE_SECONDS = 60 " in client and data["timeout_seconds"] == 120
    # A flag a later edit could hand the key, another host, another trust list or another path through is refused.
    assert data["forbidden_flags"] == ["--token", "--key", "--host", "--cafile", "--bundle", "--insecure", "--header", "--url", "--path"]
    for flag in data["forbidden_flags"]:
        edited = copy.deepcopy(data)
        edited["argv_by_profile"]["https"] = [*argv, flag, "x"]
        with pytest.raises(profile.ProfileError, match=f"argument {flag} is a forbidden flag"):
            profile.validate(edited, "cloud-audit", "github-org")


# Step two of the same lane: the image's other program, on the same arguments and the same frame, reads what protects each
# repository's default branch. Failed before the profile file.


def test_the_repositories_profile_runs_the_images_other_program_on_the_settings_profiles_own_arguments():
    data = profile.load("cloud-audit", "github-org", catalog_profile="repositories").data
    first = profile.load("cloud-audit", "github-org", catalog_profile="settings").data
    # What differs from the settings profile is named here; every other key is that profile's own, the arguments, the
    # flags a later edit could hand something through and the way the key is given among them.
    differs = {"id", "catalog_profile", "binary", "timeout_seconds", "parser", "estimate", "cleanup"}
    assert data.keys() == first.keys() and {key for key in data if data[key] != first[key]} == differs
    assert (data["id"], data["catalog_profile"], data["parser"]) == ("github-org.repositories", "repositories", "github_repos_v1")
    assert data["binary"] == "/opt/knight/github_repos.py" and first["binary"] == "/opt/knight/github_org.py"
    # The client's own deadline ends before the container's, and the estimate names the client's most.
    client = (ROOT / "containers/github-org" / "github_repos.py").read_text(encoding="utf-8")
    assert "\nDEADLINE_SECONDS = 600 " in client and data["timeout_seconds"] == 660
    # The organization, the list and the list once more: an organization with no repository takes these three.
    assert data["estimate"]["requests_at_least"] == {"https": 3}
    assert "\nMAX_REQUESTS = 500\n" in client and "500" in data["estimate"]["more_when"]
    # The signer reads what the count above leaves out, and what a low rate makes of it.
    for words in ("one repository that is not archived takes at least 4", "no faster than the scope's rate",
                  "at 1 a second 500 take more than eight minutes", "a read not done in ten ends with nothing kept", "up to 1,500 more"):
        assert words in data["estimate"]["more_when"], words
    # Three such reads, one after another, outlive an approval of the usual ten minutes: the estimate names the longest.
    assert f"sign with --ttl {approval.TTL_MAX_MINUTES} and check one organization at a time (one knight verify run, with --finding " \
        "once for each finding of that organization)" in data["estimate"]["more_when"]
    for flag in data["forbidden_flags"]:
        edited = copy.deepcopy(data)
        edited["argv_by_profile"]["https"].extend([flag, "x"])
        with pytest.raises(profile.ProfileError, match=f"argument {flag} is a forbidden flag"):
            profile.validate(edited, "cloud-audit", "github-org")


# --- jwt_tool live names its token check by id -----------------------------------
# The live profile sends its tokens to the path of the signed token_checks entry the call names by id, and compares
# each reply with that entry's canary: the call never carries either, the harness fills both into
# the command line (run.token_check_slots), so args_sha256 binds them, and no text the call wrote reaches the request.
# Failed before: there was no live profile and no token_check_ref input type.

LIVE_INPUTS = {"scheme": "http", "port": 3000, "attack": "alg_none", "check": "whoami"}
LIVE_SLOTS = {"resolved_ip": "172.18.0.2", "target": "juice-shop.lab.test", "limits.requests_per_second_per_target": "10",
              "identity.path": "/rest/user/whoami", "identity.canary": "alice@lab.test"}


def _live() -> profile.Profile:
    return profile.load("identity", "jwt_tool", catalog_profile="live")


def test_jwt_tool_live_names_its_token_check_by_id_and_takes_the_path_and_canary_from_the_harness():
    prof = _live()
    argv = prof.argv(LIVE_INPUTS, LIVE_SLOTS)
    assert argv[0] == "jwt_tool" and argv[1] == "live" and prof.binary == "/opt/knight/jwt.py"
    assert [argv[argv.index(flag) + 1] for flag in ("--attack", "--address", "--host", "--path", "--canary", "--rate")] == [
        "alg_none", "172.18.0.2", "juice-shop.lab.test", "/rest/user/whoami", "alice@lab.test", "10"]
    # The id names the signed entry and is no argument of its own.
    assert prof.values(LIVE_INPUTS)["check"] == "whoami" and "whoami" not in argv
    assert prof.data["inputs"]["check"] == {"type": "token_check_ref"}
    # One rounds input, 1 by default, 3 for knight verify's one fresh call, and nothing else.
    assert argv[-2:] == ["--rounds", "1"] and prof.argv(LIVE_INPUTS | {"rounds": "3"}, LIVE_SLOTS)[-2:] == ["--rounds", "3"]
    with pytest.raises(profile.ProfileError):
        prof.values(LIVE_INPUTS | {"rounds": "2"})
    for value in (*_ID_INPUT_REFUSALS, "A" * 64, "/rest/user/whoami", "alice@lab.test"):
        with pytest.raises(profile.ProfileError) as refused:
            prof.values(LIVE_INPUTS | {"check": value})
        assert str(refused.value) == ("the check input is not a token check's id: a lower case id of 1 to 64 letters, digits, "
                                      "hyphens and underscores that starts with a letter"), value
    # The four attacks of this version alone: key_confusion comes later.
    with pytest.raises(profile.ProfileError):
        prof.values(LIVE_INPUTS | {"attack": "key_confusion"})
    assert prof.data["inputs"]["attack"]["values"] == ["alg_none", "null_sig", "psychic_sig", "jwks_inject"]
    # The id form is scope.py's, copied so profile.py loads no scope module.
    from knight import scope

    assert profile.TOKEN_CHECK_ID.pattern == scope.TOKEN_CHECK_ID.pattern and profile.IDENTITY_SLOTS == {"identity.path", "identity.canary"}


@pytest.mark.parametrize("edit, message", [
    (lambda d: d["inputs"]["check"].update(default="whoami"), "token_check_ref input check takes no default; the call names the token check"),
    (lambda d: d["argv_by_profile"]["https"].remove("{identity.path}"),
     "token_check_ref input check needs {identity.path} and {identity.canary} in every argument template"),
    (lambda d: d["argv_by_profile"]["http"].remove("{identity.canary}"),
     "token_check_ref input check needs {identity.path} and {identity.canary} in every argument template"),
    (lambda d: d["inputs"].update(other={"type": "token_check_ref"}),
     "token_check_ref input check must be the one such input of an identity lane profile that takes its key on standard input"),
    (lambda d: d["inputs"].pop("check"), "unknown slot {identity.path}"),
])
def test_a_token_check_ref_input_is_held_to_its_rules_in_the_profile_file(tmp_path, edit, message):
    doc = yaml.safe_load((ROOT / "profiles" / "identity" / "jwt_tool.live.yaml").read_text())
    edit(doc)
    (tmp_path / "profiles" / "identity").mkdir(parents=True)
    (tmp_path / "profiles" / "identity" / "jwt_tool.live.yaml").write_text(yaml.safe_dump(doc))
    with pytest.raises(profile.ProfileError, match=re.escape(message)):
        profile.load("identity", "jwt_tool", tmp_path, catalog_profile="live")


def test_only_a_profile_with_a_token_check_ref_input_may_name_the_identity_slots():
    # An argv_when_set entry or a template of any other profile that names {identity.path} or {identity.canary} is
    # refused, since no signed entry would fill it.
    doc = yaml.safe_load((ROOT / "profiles" / "identity" / "jwt_tool.live.yaml").read_text())
    data = dict(doc, inputs={key: value for key, value in doc["inputs"].items() if key != "check"})
    with pytest.raises(profile.ProfileError, match=re.escape("unknown slot {identity.path}")):
        profile.validate(data, "identity", "jwt_tool")


# --- A profile that takes its network away, `network: none` -----------------------
# Failed before: the key was unknown to profile.py and no jwt_tool.offline.yaml was there to load.


def _offline_doc() -> dict:
    return yaml.safe_load((ROOT / "profiles" / "identity" / "jwt_tool.offline.yaml").read_text(encoding="utf-8"))


def test_jwt_tool_offline_loads_with_no_network_and_every_other_profile_runs_behind_its_guard():
    prof = profile.load("identity", "jwt_tool", catalog_profile="offline")
    assert prof.no_network and prof.egress_port_input is None and prof.data["class"] == "analyze"
    assert prof.data["credential_delivery"] == "stdin" and prof.data["reads_key_once"] is True
    # The key takes the network away and never gives one, so no profile gets an open network by naming it.
    assert profile.NO_NETWORK == container.NONE == "none"
    named = [path.name for path in sorted((ROOT / "profiles").rglob("*.yaml")) if "network" in yaml.safe_load(path.read_text(encoding="utf-8"))]
    assert named == ["kubescape.yaml", "directory-paths.yaml", "jwt_tool.offline.yaml", "ghidra.export.yaml", "re-identify.identify.yaml", "rea.static.yaml",
                     "rea.unpack.yaml"]
    assert profile.load("identity", "jwt_tool", catalog_profile="live").no_network is False


@pytest.mark.parametrize("value", ["bridge", "host", "None", "", None, True, ["none"]])
def test_the_network_key_takes_one_value(value):
    with pytest.raises(profile.ProfileError, match=re.escape(f"network {value!r} is refused: the key takes 'none' alone")):
        profile.validate(_offline_doc() | {"network": value}, "identity", "jwt_tool")


def test_a_profile_with_no_network_names_nothing_that_needs_one():
    assert profile.NEEDS_NETWORK == ("egress_port", "proxy", "broker", "resolve_argv", "model_pipe", "conversations", "family_args")
    doc = _offline_doc()
    # _validate_no_network alone, since another rule of profile.validate refuses some of these first.
    for key in profile.NEEDS_NETWORK:
        with pytest.raises(profile.ProfileError, match=f"a profile with network: none sends nothing, so it names no {key}$"):
            profile._validate_no_network(doc | {key: "x"}, "identity", doc["inputs"], list(doc["argv_by_profile"].values()))
    with pytest.raises(profile.ProfileError, match="so it names no finding input$"):
        profile._validate_no_network(doc, "identity", {"finding": {"type": "finding"}}, [])
    with pytest.raises(profile.ProfileError, match=re.escape("so no argument template passes {resolved_ip}")):
        profile._validate_no_network(doc, "identity", doc["inputs"], [["jwt_tool", "{resolved_ip}"]])
    with pytest.raises(profile.ProfileError, match="network: none is refused in the osint lane"):
        profile._validate_no_network(doc, "osint", doc["inputs"], [])


@pytest.mark.parametrize("estimate", [
    {"requests_at_least": {"common": 1}},
    {"requests_at_least": {"common": False}},
    {"requests_at_least": {}},
    {"requests_at_most": "list"},
    {"requests_at_least": {"common": 0}, "more_when": "it sends more"},
])
def test_a_profile_with_no_network_estimates_no_request(estimate):
    with pytest.raises(profile.ProfileError, match="sends no request, so its estimate is requests_at_least 0 for each mode, and nothing else"):
        profile.validate(_offline_doc() | {"estimate": estimate}, "identity", "jwt_tool")


def test_a_guarded_profile_still_estimates_one_request_or_more():
    # The floor of 0 is a profile's with no network alone.
    doc = {key: value for key, value in _offline_doc().items() if key != "network"}
    with pytest.raises(profile.ProfileError, match="a whole number of at least 1"):
        profile.validate(doc, "identity", "jwt_tool")


# --- The one command line that records traffic -----------------------------------------------------------
# Each test below failed before: there was no sensor_ref input, no sensor slot and no rule for a capture profile.


def _recording_data(**change):
    argv = {word: [length if arg == profile.SNAPLEN else arg for arg in profile.RECORDING_ARGV] for word, length in profile.CAPTURE_SNAPLEN.items()}
    data = {"tool": "tshark", "lane": "capture", "class": "capture", "build": "tshark", "binary": "/usr/bin/dumpcap", "seccomp": "tshark-capture",
            "mode_input": "keep", "forbidden_flags": ["-r"], "output": {"capture.pcapng": {"max_bytes": profile.MAX_CAPTURE_BYTES}},
            "inputs": {"sensor": {"type": "sensor_ref"}, "keep": {"type": "enum", "values": ["first_128_bytes", "full"]},
                       "stop_after": {"type": "enum", "values": ["duration:60", "duration:300"], "default": "duration:300"}},
            "argv_by_profile": argv, "parser": "tshark_v1", "estimate": {"requests_at_least": {word: 0 for word in argv}}}
    return {**data, **change}


def test_the_recording_command_line_is_held_word_by_word():
    data = _recording_data()
    profile.validate(data, "capture", "tshark")
    first, full = data["argv_by_profile"]["first_128_bytes"], data["argv_by_profile"]["full"]
    assert first[first.index("-s") + 1] == "128" and full[full.index("-s") + 1] == "262144"
    # Any word more, fewer or other is refused, a decoding flag, a file name and a second interface among them.
    for change in (["-V"], ["-i", "eth9"], ["-b", "files:2"], ["-I"], ["-D"], ["--process-info=full"]):
        with pytest.raises(profile.ProfileError, match="is not the one command line that records traffic"):
            profile.validate(_recording_data(argv_by_profile={"first_128_bytes": [*first, *change], "full": full}), "capture", "tshark")
    for at, word in ((first.index("-w") + 1, "/tmp/x"), (first.index("-s") + 1, "262144"), (first.index("-f") + 1, "tcp"),
                     (first.index("-i") + 1, "eth0"), (first.index(f"filesize:{profile.CAPTURE_STOP_KB}"), "filesize:99999")):
        with pytest.raises(profile.ProfileError, match="is not the one command line that records traffic"):
            profile.validate(_recording_data(argv_by_profile={"first_128_bytes": [*first[:at], word, *first[at + 1:]], "full": full}), "capture", "tshark")


@pytest.mark.parametrize(("change", "why"), [
    ({"inputs": {"keep": {"type": "enum", "values": ["first_128_bytes", "full"]}}}, "takes a sensor_ref input named sensor"),
    ({"mode_input": "stop_after"}, "takes a sensor_ref input named sensor and a mode input named keep"),
    ({"argv_when_set": {}}, "adds no word to its command line"),
    ({"family_args": {"6": ["-6"]}}, "adds no word to its command line"),
    ({"resolve_argv": ["tshark"]}, "adds no word to its command line"),
    ({"output": None}, "declares one output member"),
    # Both failed before: such a call ended done with no recording kept and nothing that said so.
    ({"parser": None}, "names the parser tshark_v1"),
    ({"parser": "zeek_v1"}, "names the parser tshark_v1"),
    # Failed before: every argument was held and the program was not, so tshark itself, which takes the same
    # flags and carries every protocol decoder, could have had the capture container's network and NET_RAW.
    ({"binary": "/usr/bin/tshark"}, "runs /usr/bin/dumpcap, which decodes nothing"),
    ({"binary": "dumpcap"}, "runs /usr/bin/dumpcap, which decodes nothing"),
    ({"build": "zeek"}, "from the image built in containers/tshark/"),
    ({"seccomp": "zap-active"}, "under seccomp tshark-capture"),
    ({"seccomp": None}, "under seccomp tshark-capture"),
    ({"output": {"capture.pcapng": {"max_bytes": profile.MAX_CAPTURE_BYTES + 1}}}, "declares one output member"),
], ids=["no-sensor", "mode", "when-set", "family", "resolve", "no-output", "no-parser", "another-parser", "tshark-itself", "a-bare-name",
        "another-image", "another-seccomp", "no-seccomp", "output-past-the-parser"])
def test_a_recording_profile_that_loosens_a_rule_is_refused(change, why):
    with pytest.raises(profile.ProfileError, match=why):
        profile._validate_recording(_recording_data(**change))


def test_a_recording_profile_gives_the_two_inputs_the_gate_judges_no_default_and_every_capture_a_stop():
    for name, value in (("sensor", "sensor-a"), ("keep", "first_128_bytes")):
        data = _recording_data()
        data["inputs"][name] = {**data["inputs"][name], "default": value}
        with pytest.raises(profile.ProfileError, match="take no default; the call names both"):
            profile.validate(data, "capture", "tshark")
    for stops in ({"type": "enum", "values": ["packets:5"]}, {"type": "enum", "values": ["duration:0"]}, {"type": "int", "min": 1, "max": 9}):
        data = _recording_data()
        data["inputs"]["stop_after"] = stops
        with pytest.raises(profile.ProfileError, match="takes an enum input named stop_after"):
            profile.validate(data, "capture", "tshark")


def test_a_size_stop_leaves_a_capture_the_parser_reads():
    # The stop is checked after each packet, so the file passes it by one packet, its block and the statistics at most.
    assert profile.CAPTURE_STOP_KB * 1000 + 262144 + 1024 < profile.MAX_CAPTURE_BYTES


def test_the_sensor_slots_and_input_are_the_recording_profiles_alone():
    for lane, tool, data in (("capture", "zeek", {"class": "analyze", "tool": "zeek"}), ("scout", "nmap", {"lane": "scout", "tool": "nmap", "class": "recon"})):
        prof = _recording_data(**data)
        prof["argv_by_profile"] = {word: [tool, *argv[1:]] for word, argv in prof["argv_by_profile"].items()}
        with pytest.raises(profile.ProfileError, match="a sensor_ref input is only for the profile that records traffic"):
            profile.validate(prof, lane, tool)
        del prof["inputs"]["sensor"]
        with pytest.raises(profile.ProfileError, match=r"unknown slot \{sensor\.interface\}"):
            profile.validate(prof, lane, tool)


def test_a_sensor_ref_input_takes_a_sensors_name_and_no_text():
    from knight import scope

    assert profile.SENSOR_REF.pattern == scope.SENSOR_NAME.pattern and set(profile.CAPTURE_SNAPLEN) == set(scope.CAPTURE_KEEPS)
    prof = profile.Profile(_recording_data())
    assert prof.values({"sensor": "sensor-a", "keep": "full"})["sensor"] == "sensor-a"
    for value in (*(v for v in _ID_INPUT_REFUSALS), "a" * 32, "sensor_a"):
        if isinstance(value, str) and scope.SENSOR_NAME.fullmatch(value):
            continue
        with pytest.raises(profile.ProfileError, match="^the sensor input is not a capture sensor's name"):
            prof.values({"sensor": value, "keep": "full"})


# --- A workflow's typed steps -------------------------------------
# A workflow_steps input, a new input type, takes sign_in, first and once, an open next, and fill steps; a steps input
# does not, so the browse profile, which changes no data, never types into a field or signs in. Both are a step list a
# person writes (profile.STEPS_TYPES), and each reader of one reads the other alike. Each test below failed before:
# profile.py had no workflow_steps type, steps_refusal took no workflow flag, and sign_in and fill were unknown types.
WF_OPEN = {"type": "open", "path": "/shop/weak/cart"}
WF_FILL = {"type": "fill", "role": "textbox", "name": "Note", "value": "leave at the door"}
# Well-known test card numbers, each built from pieces so no card-shaped text stands in this file: the repository's own
# leak guard (.gitleaks.toml, payment-card) refuses a commit that adds one, as it should.
VISA, AMEX, DISCOVER = "4" + "1" * 15, "3782" + "8224" + "6310005", "6011" + "0009" + "9013" + "9424"


def grouped(digits: str, sep: str) -> str:
    return sep.join(digits[at:at + 4] for at in range(0, len(digits), 4))


def workflow_profile_data():
    data = browse_profile()
    data["inputs"]["steps"]["type"] = "workflow_steps"
    return data


def test_a_workflow_steps_input_takes_the_workflow_grammar_and_a_steps_input_never_does():
    steps = [{"type": "sign_in"}, WF_OPEN, WF_FILL, {"type": "click", "role": "button", "name": "Pay"}]
    data = workflow_profile_data()
    profile.validate(data, "web", "playwright")
    assert profile.Profile(data).values({"steps": steps})["steps"] == profile.steps_word(steps, workflow=True)
    # A browse job's list, with no sign_in, is no workflow's.
    with pytest.raises(profile.ProfileError, match=re.escape("steps: the first step must be sign_in")):
        profile.Profile(data).values({"steps": [{"type": "open", "path": "/"}, {"type": "capture"}]})
    with pytest.raises(profile.ProfileError, match=re.escape("steps: step 1: type 'sign_in' is not one of open, click, capture")):
        profile.Profile(browse_profile()).values({"steps": steps})
    with pytest.raises(profile.ProfileError, match=re.escape("steps: step 2: type 'fill' is not one of open, click, capture")):
        profile.Profile(browse_profile()).values({"steps": [{"type": "open", "path": "/"}, WF_FILL]})
    assert profile.STEPS_TYPES == ("steps", "workflow_steps") and set(profile.STEPS_TYPES) <= profile.INPUT_TYPES
    # The browse profile on disk keeps its steps type.
    assert profile.load("web", "playwright", catalog_profile="browse").data["inputs"]["steps"]["type"] == "steps"


def test_a_workflow_steps_input_takes_no_default_and_is_passed_in_every_template():
    data = workflow_profile_data()
    data["inputs"]["steps"]["default"] = [{"type": "sign_in"}, WF_OPEN]
    with pytest.raises(profile.ProfileError, match="workflow_steps input steps takes no default; a person writes the step list for each call"):
        profile.validate(data, "web", "playwright")
    data = workflow_profile_data()
    data["argv_by_profile"]["https"] = [w for w in data["argv_by_profile"]["https"] if w not in ("--steps", "{inputs.steps}")]
    with pytest.raises(profile.ProfileError, match="workflow_steps input steps must be passed in every argument template, so args_sha256 binds it"):
        profile.validate(data, "web", "playwright")


def test_the_profiles_behind_the_recording_relay_are_these_and_every_site_asks_the_one_predicate():
    """Failed before: the crawl asks behind_relay, which did not exist here, and a join that
    kept both names left a workflow out at the sites that ask the other. A profile that joins the relay joins this table."""
    import knight.run as run

    behind = {"api-map.browser", "playwright.workflow", "playwright.variant", "stealth.crawl"}
    held = {}
    for path in sorted((ROOT / "profiles").glob("*/*.yaml")):
        tool, _, name = path.stem.partition(".")
        prof = profile.load(path.parent.name, tool, catalog_profile=name or None)
        held[path.stem] = profile.behind_relay(prof)
        # An unmeasured knight-net daemon holds each of them, and nothing else.
        unmeasured = {"name": run.daemons.KNIGHT_NET, "host": "unix:///run/knight-net/docker.sock", "rootless": True, "userns": False}
        assert (run.relay_held(prof, unmeasured) == run.RELAY_KNIGHT_NET_UNMEASURED) is held[path.stem], path
        assert (run.relay_refusal(prof, {"scheme": "https"}, "web", {}) is not None) is held[path.stem], path
    assert {name for name, is_behind in held.items() if is_behind} == behind
    assert not hasattr(profile, "takes_relay")


def test_no_module_of_knights_binds_one_function_name_twice():
    """Parts 8 and 9 each brought a behind_relay, git kept both and Python used the last, so a
    signed-in map had no relay and no hold, and no check said so. A name bound twice in one scope is allowed for typing's
    overloads alone. Failed before the join was settled: src/knight/profile.py named behind_relay twice."""
    import ast

    def named(node, name):
        return any(getattr(d, "id", getattr(d, "attr", None)) == name for d in node.decorator_list)

    twice, read = [], 0
    folders = ("src/knight", "sandbox/proxy", "containers/browser", "containers/browser-signin", "containers/stealth", "containers/signin")
    assert all(any((ROOT / folder).rglob("*.py")) for folder in folders)
    for path in sorted(p for folder in folders for p in (ROOT / folder).rglob("*.py")):
        read += 1
        for scope in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(scope, (ast.Module, ast.ClassDef)):
                continue
            seen = set()
            for node in scope.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    if named(node, "overload") or any(isinstance(d, ast.Attribute) and d.attr in ("setter", "deleter") for d in node.decorator_list):
                        continue
                    if node.name in seen:
                        twice.append(f"{path.relative_to(ROOT)}:{node.lineno} {node.name}")
                    seen.add(node.name)
    assert read > 100 and twice == []


def test_every_reader_of_a_step_list_reads_a_workflows_alike(monkeypatch):
    # The advisor never writes one; exec_sha256 binds its word's SHA-256 (binding.members); knight approve prints it.
    from knight import advisor, binding, cli

    # Every kind of step list is in the advisor's set, which a later kind may widen, and so is each input a person alone writes
    # that this tree knows: a browse job's steps, a workflow's, and a disguised crawl's paths.
    assert frozenset(profile.STEPS_TYPES) <= advisor.PERSON_WRITTEN <= profile.INPUT_TYPES
    assert {"steps", "workflow_steps", "paths"} & profile.INPUT_TYPES <= advisor.PERSON_WRITTEN
    steps = [{"type": "sign_in"}, WF_OPEN, {"type": "click", "role": "button", "name": "Pay"}]
    word = profile.steps_word(steps, workflow=True)
    data = workflow_profile_data()
    raw = (ROOT / "profiles" / "web" / "playwright.browse.yaml").read_bytes()
    bound = binding.members("web", "playwright", "browse", {"steps": steps}, read=(profile.Profile(copy.deepcopy(data)), raw))
    assert bound["steps_sha256"] == {"steps": hashlib.sha256(word.encode("utf-8")).hexdigest()}
    monkeypatch.setattr(profile, "load", lambda *a, **k: profile.Profile(copy.deepcopy(data)))
    assert cli._steps_shown({"lane": "web", "tool": "playwright", "profile": "browse", "inputs": {"steps": steps}}) == f"  steps {word}"
    # Each reader names the shared types, never the one word "steps" alone.
    for module in (binding, cli):
        source = Path(module.__file__).read_text(encoding="utf-8")
        assert 'spec["type"] == "steps"' not in source and "profile.STEPS_TYPES" in source, module.__name__


@pytest.mark.parametrize("value", [
    grouped(VISA, " "), grouped(VISA, "-"), VISA, f"card {VISA} please", AMEX, grouped(DISCOVER, " "), VISA + "1", VISA + " 1",
    "x" + VISA, grouped(VISA, " ") + " 111",
    # A card with its expiry after it, one run of 18 digits whose Luhn sum fails whole: read window by window.
    grouped(VISA, " ") + " 12/26",
    # Whatever stands between two digits is dropped, and a digit of any width or script is one.
    # Each passed before: one space or dash alone was read as nothing, and [0-9] took ASCII digits alone.
    grouped(VISA, " ").replace(" ", "  ", 1), grouped(VISA, "-").replace("-", "--", 1), grouped(VISA, "."), grouped(VISA, "/"),
    grouped(VISA, " x "), grouped(VISA, "\u00a0"), grouped(VISA, "\u200b"),
    "".join(chr(0xFF10 + int(d)) for d in VISA), "".join(chr(0x0660 + int(d)) for d in VISA),
])
def test_a_fill_value_with_a_payment_cards_shape_is_refused(value):
    assert profile.steps_refusal([{"type": "sign_in"}, WF_OPEN, dict(WF_FILL, value=value)], workflow=True) == (
        "step 3: value has a payment card number's shape, which a step may not carry")


@pytest.mark.parametrize("value", [
    # A 16-digit number with no window of 13 to 19 digits that passes the Luhn check; many another one has such a window
    # and is refused, which the operator sees.
    "1" + "0" * 12 + "100", grouped(VISA[:12], " "), VISA[:12], "+1 " + "-".join(("555", "123", "4567")), "order 12345",
    "two 41 11",
])
def test_a_fill_value_without_a_cards_shape_passes(value):
    assert profile.steps_refusal([{"type": "sign_in"}, WF_OPEN, dict(WF_FILL, value=value)], workflow=True) is None


@pytest.mark.parametrize("field", ["name", "value"])
def test_a_fill_name_or_value_with_a_callback_tokens_shape_is_refused(field):
    steps = [{"type": "sign_in"}, WF_OPEN, dict(WF_FILL, **{field: "ref " + UUID_SAMPLE.upper()})]
    assert profile.steps_refusal(steps, workflow=True) == f"step 3: {field} holds a callback token's shape, which a step may not carry"


def test_the_lab_checkouts_steps_take_the_workflow_grammar():
    # The answer key's flows are a workflow's step lists as written, and no browse job's.
    key = yaml.safe_load((ROOT / "lab" / "answers" / "workflow.yaml").read_text())
    for flow in key["flows"]:
        assert profile.steps_refusal(flow["steps"], workflow=True) is None, flow["name"]
        assert profile.steps_refusal(flow["steps"]) is not None, flow["name"]


# The output of a tool with no reader is shown to the operator as it stands, so a tool that holds a secret may not have it so.
# Failed before: each loaded.
@pytest.mark.parametrize("change", [
    {"broker": {}}, {"credential_delivery": "stdin"}, {"model_pipe": {}},
    *({"argv_by_profile": {"http": ["tool", "--value", f"{{{slot}}}"]}} for slot in sorted((*profile.ACCOUNT_SLOTS, profile.CANARY_DOC_SLOT, profile.OBTAIN_FORM_SLOT))),
    {"argv_when_set": {"account": ["--user", "{account.username_field}"]}},
], ids=lambda change: json.dumps(change)[:60])
def test_a_profile_whose_tool_holds_a_secret_never_names_the_parser_that_reads_nothing(change):
    from knight import kept

    plain = {"parser": profile.UNREAD_PARSER, "argv_by_profile": {"http": ["tool", "--address", "{resolved_ip}"]}}
    assert profile.UNREAD_PARSER == kept.PARSER and profile._refuse_unread_secrets(plain) is None
    with pytest.raises(profile.ProfileError, match="names a parser of its own, never kept_output_v1"):
        profile._refuse_unread_secrets({**plain, **change})
    assert profile._refuse_unread_secrets({**plain, **change, "parser": "signin_v1"}) is None


def test_the_loading_check_itself_refuses_a_sign_in_profile_with_that_parser():
    prof = profile.load("web", "signin", catalog_profile="account")
    data = {**prof.data, "parser": profile.UNREAD_PARSER}
    with pytest.raises(profile.ProfileError, match="names a parser of its own, never kept_output_v1"):
        profile.validate(data, "web", "signin")
