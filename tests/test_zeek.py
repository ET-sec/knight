"""Zeek's image folder and its one profile (containers/zeek/, profiles/capture/zeek.yaml), read as files.

Zeek reads a stored recording, with no network, and prints the rows zeek_v1 reads. No test here needs
Docker: the probes of 2026-12-22 ran containers/zeek/knight_rows.zeek on Zeek's own image, and the live capture test is to run the
built one. Each test below failed before: there was no such folder or profile, and no profile could name a
recording's hash inside a word.
"""

from __future__ import annotations

import hashlib
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

import imagescript

from knight import estimate, parse, profile, supply

ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT / "profiles" / "capture" / "zeek.yaml"
PIN = hashlib.sha256(b"a recording").hexdigest()


@pytest.fixture
def dockerfile():
    """Reads the image's Dockerfile when a test asks: its instructions alone, each on one line, no comment.

    The reader is handed out and not the text, so where the file is missing each test fails by itself, never in its setup.
    """
    def read():
        text = (ROOT / "containers/zeek" / "Dockerfile").read_text(encoding="utf-8")
        return [line for line in supply._logical_lines(text) if line and not line.startswith("#")]
    return read


def _harden():
    """containers/zeek/harden.py as a module, loaded from its path, so a test can run its strip step on a folder of its own."""
    return imagescript.load(ROOT / "containers/zeek" / "harden.py")


def test_loading_the_script_leaves_nothing_in_its_build_folder(monkeypatch):
    """Failed before its fix: Python kept its compiled copy there, and Knight refuses a build folder that holds one, so a test that
    hashes the folder later in the same run would fail."""
    monkeypatch.setattr(sys, "dont_write_bytecode", False)
    _harden()
    assert not (ROOT / "containers/zeek" / "__pycache__").exists()


def test_the_profile_reads_one_stored_recording_on_standard_input_with_no_network():
    prof = profile.load("capture", "zeek")
    assert (prof.tool_class, prof.binary, prof.data["build"]) == ("analyze", "/usr/local/zeek/bin/zeek", "zeek")
    assert profile.reads_recording(prof.data) and profile.unguarded(prof.data) and not profile.records_traffic(prof.data)
    assert prof.data["argv_by_profile"] == {"rows": ["zeek", "-C", "-r", "-", "/opt/knight/knight_rows.zeek", "KnightRows::capture={inputs.capture}"]}
    assert prof.data["capabilities"] == [] and "egress_port" not in prof.data and "image" not in prof.data
    assert prof.data["inputs"]["capture"] == {"type": "capture_ref", "max_bytes": profile.MAX_CAPTURE_BYTES}
    # Never empty: the script's last row stands even after a recording with no connection.
    assert prof.output_manifest == {"rows.jsonl": parse.MAX_INPUT} and prof.may_be_empty == frozenset()
    assert prof.data["parser"] == "zeek_v1"
    # The hash is filled into its one word, so the argument hash an approval binds names the one recording.
    assert prof.argv({"capture": PIN}, {})[-1] == f"KnightRows::capture={PIN}"


def test_a_recordings_hash_may_stand_inside_a_word_and_no_other_input_may():
    data = yaml.safe_load(PROFILE.read_text(encoding="utf-8"))
    profile.validate(data, "capture", "zeek")
    rows = list(data["argv_by_profile"]["rows"])
    # The mode input is an enum: inside a word it is still refused, as every slot but a capture_ref one is, and so is a
    # word around the capture that is no script variable's name.
    for word in ("KnightRows::mode={inputs.mode}", "--load={inputs.capture}", "Knight Rows={inputs.capture}"):
        data["argv_by_profile"]["rows"] = [*rows, word]
        with pytest.raises(profile.ProfileError, match="must be a whole argument"):
            profile.validate(data, "capture", "zeek")
    # A template that drops the recording's hash binds no recording.
    data["argv_by_profile"]["rows"] = rows[:-1]
    with pytest.raises(profile.ProfileError, match="must be passed in every argument template"):
        profile.validate(data, "capture", "zeek")
    # A value slot left unfilled stays as written, so the template hash is the same before the call names its capture.
    assert profile.fill(["KnightRows::capture={inputs.capture}"], {}) == ["KnightRows::capture={inputs.capture}"]


@pytest.mark.parametrize("value", ["x y", "", "A" * 64, PIN + "\n", "-" + PIN[1:], PIN[:63]])
def test_a_slot_inside_a_word_is_filled_with_a_sha256_alone(value):
    """Red before, where `fill` left such a word as written whatever it was handed: the 64 digits
    were held only where an input is read, so `fill` itself now holds the one value a slot inside a word may take."""
    with pytest.raises(profile.ProfileError, match="inside a word takes a SHA-256 alone"):
        profile.fill(["KnightRows::capture={inputs.capture}"], {"inputs.capture": value})
    assert profile.fill(["KnightRows::capture={inputs.capture}"], {"inputs.capture": PIN}) == [f"KnightRows::capture={PIN}"]


@pytest.mark.parametrize("flag", ["-i", "--iface", "-w", "--writefile", "-e", "--exec", "-b", "--bare-mode", "-p", "--prefix",
                                  "-f", "--filter", "-s", "-U", "-G", "-H", "-t", "-X", "-a", "-F", "--pseudo-realtime"])
def test_each_zeek_flag_but_the_two_the_template_uses_is_refused(flag):
    # Each reads a live interface, a file or code, writes a file, loads more or fewer scripts, or prints something else.
    data = yaml.safe_load(PROFILE.read_text(encoding="utf-8"))
    data["argv_by_profile"]["rows"].insert(1, flag)
    with pytest.raises(profile.ProfileError, match="is a forbidden flag"):
        profile.validate(data, "capture", "zeek")


def test_a_parse_sends_nothing_and_the_estimate_counts_no_request():
    prof = profile.load("capture", "zeek")
    job = {"rank": 1, "key": "k", "target": "10.20.0.5", "inputs": {"capture": PIN}}
    made = estimate._job(job, prof, prof.values(job["inputs"]), rate=50)
    assert made["requests"] == 0 and prof.data["estimate"]["requests_at_least"] == {"rows": 0}


@pytest.mark.parametrize(("lane", "tool"), [("capture", "zeek"), ("capture", "tshark")])
def test_a_profile_that_sends_nothing_estimates_exactly_no_request(lane, tool):
    """Red before, where the one profile that records traffic took any floor of 0 or more: a
    profile with no guard, one that records traffic or reads a recording, sends nothing, so its estimate is a floor of
    exactly 0 in every mode and never a cap, the rule M7's own estimate change takes."""
    data = yaml.safe_load((ROOT / "profiles" / lane / f"{tool}.yaml").read_text(encoding="utf-8"))
    profile.validate(data, lane, tool)
    mode = sorted(data["argv_by_profile"])[0]
    for estimate_says in ({"requests_at_least": {**data["estimate"]["requests_at_least"], mode: 1}},
                          {"requests_at_most": next(iter(data["inputs"]))}):
        with pytest.raises(profile.ProfileError, match="must give 0 for each mode"):
            profile.validate({**data, "estimate": estimate_says}, lane, tool)


def test_the_image_is_zeeks_own_by_the_digest_its_lock_pins_with_the_script_and_the_wrapper(dockerfile):
    lines = dockerfile()
    lock = supply.read_lock("zeek", ROOT)
    artifact, *packages = lock["artifacts"]
    froms = [line.split(" ")[1] for line in lines if line.startswith("FROM ")]
    # The wrapper's Go builder is nmap's, digest for digest, so one bump moves both; the last stage is Zeek's own image.
    nmaps = [line.split(" ")[1] for line in supply._logical_lines((ROOT / "containers/nmap" / "Dockerfile").read_text(encoding="utf-8")) if line.startswith("FROM golang:")]
    assert froms == [*nmaps, artifact["ref"]] and all(supply.DIGEST_REF.fullmatch(f) for f in froms)
    final = lines[max(n for n, line in enumerate(lines) if line.startswith("FROM ")):]
    assert [line for line in final if line.startswith(("COPY ", "RUN "))] == [
        "COPY --chmod=0555 knight_rows.zeek harden.py /opt/knight/",
        'RUN --network=none ["/usr/bin/python3", "-I", "-B", "/opt/knight/harden.py"]',
        'RUN --network=none ["/usr/local/zeek/bin/zeek", "--parse-only", "/opt/knight/knight_rows.zeek"]',
        "COPY --from=wrapper --chmod=0555 /out/knight-wrapper /usr/local/bin/knight-wrapper"]
    assert final[-2:] == ["USER 65534:65534", 'ENTRYPOINT ["/usr/local/zeek/bin/zeek"]']
    # What the build fetches is the lock's Debian packages, each by its hash, and nothing else names an address.
    adds = [f"ADD --checksum=sha256:{p['sha256']} {p['url']} /opt/knight/debs/{p['name']}" for p in packages]
    assert len(adds) == 8 and [line for line in lines if line.startswith("ADD ") or "http" in line] == adds


def test_the_lock_and_the_build_script_name_the_same_four_debian_packages_for_both_architectures():
    """Failed before: the image kept its makers' builds of libc6, libc-bin, libssl3t64 and libdbus-1-3, each with a hole Debian had mended."""
    harden, (_, *packages) = _harden(), supply.read_lock("zeek", ROOT)["artifacts"]
    assert {p["name"] for p in packages} == {f"{name}_{version}_{arch}.deb" for name, version in harden.RAISED.items() for arch in ("amd64", "arm64")}
    assert all(p["url"].startswith("https://snapshot.debian.org/archive/debian-security/2") for p in packages)
    assert set(harden.UNNEEDED) == {"login.defs", "node-undici", "openssl", "openssl-provider-legacy", "passwd"}


class Dpkg:
    """Stands in for dpkg: keeps a list of packages, installs what a file's name says and takes out what it is told to."""

    def __init__(self, arch="amd64", skips=(), keeps=(), fails=None, newer=None):
        self.arch, self.skips, self.keeps, self.fails, self.newer, self.ran, self.words = arch, skips, keeps, fails, newer or {}, [], []
        self.has = {"libc6": "2.41-12+deb13u5", "libc-bin": "2.41-12+deb13u5", "libssl3t64": "3.5.9-1~deb13u1", "libdbus-1-3": "1.16.2-2", "openssl": "3.5.9-1~deb13u1",
                    "openssl-provider-legacy": "3.5.9-1~deb13u1", "passwd": "1:4.17.4-2", "login.defs": "1:4.17.4-2", "node-undici": "7.3.0", "zlib1g": "1", **self.newer}

    def __call__(self, words, **_):
        self.ran.append(words[1])
        self.words.append(words)
        if words[1] == self.fails:
            return subprocess.CompletedProcess(words, 1, "", "dpkg: error: made up")
        out = ""
        if words[1] == "--print-architecture":
            out = self.arch + "\n"
        elif words[1] == "--install":
            # dpkg puts an older build over a newer one unless it is told not to.
            held = set(self.newer) if "--refuse-downgrade" in words else set()
            for name, version, _arch in (Path(w).name.split("_") for w in words[2:] if not w.startswith("--")):
                self.has.update({} if name in held | set(self.skips) else {name: version})
        elif words[1] == "--purge":
            self.has = {k: v for k, v in self.has.items() if k not in words or k in self.keeps}
        elif words[1] == "--show":
            out = "".join(f"{k} {v} installed\n" for k, v in self.has.items())
        return subprocess.CompletedProcess(words, 0, out, "")


@pytest.fixture
def debs(tmp_path, monkeypatch):
    """The build script with the lock's eight files in a folder of its own, and a way to run its first step on a stand-in for dpkg."""
    harden, folder = _harden(), tmp_path / "debs"
    folder.mkdir()
    for package in supply.read_lock("zeek", ROOT)["artifacts"][1:]:
        (folder / package["name"]).write_bytes(b"x")
    monkeypatch.setattr(harden, "DEBS", str(folder))

    def run(dpkg):
        monkeypatch.setattr(harden.subprocess, "run", dpkg)
        return harden.raise_packages()
    return folder, run


@pytest.mark.parametrize("arch", ["amd64", "arm64"])
def test_the_four_packages_are_raised_the_unneeded_ones_go_and_the_fetched_files_with_them(debs, arch):
    folder, run = debs
    dpkg = Dpkg(arch)
    assert run(dpkg) == [] and not folder.exists()
    assert dpkg.has == {"libc6": "2.41-12+deb13u6", "libc-bin": "2.41-12+deb13u6", "libssl3t64": "3.5.10-1~deb13u1", "libdbus-1-3": "1.16.6-0+deb13u1", "zlib1g": "1"}
    assert dpkg.ran == ["--print-architecture", "--install", "--purge", "--show"]
    # Without --force-depends dpkg keeps a package that another one names; the three words of --show are what the check reads.
    assert dpkg.words[2] == ("dpkg", "--purge", "--force-depends", "--force-remove-essential", "login.defs", "node-undici", "openssl", "openssl-provider-legacy", "passwd")
    assert dpkg.words[3] == ("dpkg-query", "--show", "--showformat=${Package} ${Version} ${db:Status-Status}\\n")


def test_a_base_that_holds_a_newer_package_keeps_it_and_fails_the_build(debs):
    # Failed before: the older build went over the newer one, its version was the wanted one, and the hole was back in silence.
    dpkg = Dpkg(newer={"libssl3t64": "3.5.11-1~deb13u1"})
    assert debs[1](dpkg) == ["libssl3t64 is 3.5.11-1~deb13u1 installed, and not 3.5.10-1~deb13u1 installed"]
    assert dpkg.has["libssl3t64"] == "3.5.11-1~deb13u1"


def test_a_package_dpkg_did_not_raise_or_did_not_take_out_fails_the_build(debs):
    _, run = debs
    assert run(Dpkg(skips=("libc6",), keeps=("openssl",))) == [
        "libc6 is 2.41-12+deb13u5 installed, and not 2.41-12+deb13u6 installed", "the package openssl is left: 3.5.9-1~deb13u1 installed"]


@pytest.mark.parametrize("step", ["--print-architecture", "--install", "--purge", "--show"])
def test_a_dpkg_step_that_fails_ends_the_build_in_dpkgs_own_words(debs, step):
    with pytest.raises(SystemExit, match="ended 1: dpkg: error: made up"):
        debs[1](Dpkg(fails=step))


def test_an_architecture_without_its_four_files_installs_nothing(debs):
    folder, run = debs
    (folder / "libc6_2.41-12+deb13u6_amd64.deb").unlink()
    for arch in ("amd64", "riscv64"):
        dpkg = Dpkg(arch)
        [problem] = run(dpkg)
        assert f"for {arch}, and not one file for each of" in problem and dpkg.ran == ["--print-architecture"]


def test_harden_names_the_programs_the_plan_takes_out():
    harden = _harden()
    # perl-base too: Debian's base holds it, an interpreter like python3.
    for package in ("python3", "python3.13", "libpython3.13-stdlib", "perl-base", "perl", "perl-modules-5.40", "git", "jq",
                    "net-tools", "procps", "dash", "bash"):
        assert harden.named(package), package
    assert not harden.named("libc6") and not harden.named("libpcap0.8")
    assert set(harden.REQUIRED) == {"python3", "git", "jq", "net-tools", "procps", "dash"}
    for name in ("sh", "bash", "dash", "python3", "python3.13", "pydoc3", "perl", "perl5.40.1", "git", "git-upload-pack", "jq",
                 "netstat", "ps", "top", "zkg", "zeekctl"):
        assert harden.forbidden(name), name
    assert not harden.forbidden("zeek")


def test_harden_takes_out_each_listed_file_but_a_shared_library_and_every_zeek_program_but_zeek(tmp_path, monkeypatch):
    harden = _harden()
    info, zeek_bin, bins = tmp_path / "info", tmp_path / "zeek" / "bin", tmp_path / "usr" / "bin"
    for folder in (info, zeek_bin, bins, tmp_path / "zeek" / "python" / "zeekctl", tmp_path / "zeek" / "zeekctl" / "scripts" / "helpers"):
        folder.mkdir(parents=True)
    kept = [info / "libc6:amd64.postinst", bins / "libc-helper", tmp_path / "libpython3.13.so.1.0", zeek_bin / "zeek"]
    gone = [bins / "python3.13", bins / "jq", bins / "sh", zeek_bin / "zkg", zeek_bin / "zeek-cut",
            tmp_path / "zeek" / "python" / "zeekctl" / "main.py",
            # A package's own scripts and zeekctl's helpers can run too, and the first real build stopped on both.
            info / "jq.postinst", info / "python3.13-minimal:amd64.prerm", tmp_path / "zeek" / "zeekctl" / "scripts" / "helpers" / "top"]
    for path in kept + gone:
        path.write_text("x")
    (info / "libpython3.13:amd64.list").write_text(f"/.\n{tmp_path / 'libpython3.13.so.1.0'}\n")
    (info / "python3.13-minimal:amd64.list").write_text(f"{bins}\n{bins / 'python3.13'}\n")
    (info / "jq.list").write_text(f"{bins / 'jq'}\n")
    (info / "libc6:amd64.list").write_text(f"{bins / 'libc-helper'}\n")
    monkeypatch.setattr(harden, "DPKG_INFO", str(info))
    monkeypatch.setattr(harden, "ZEEK_BIN", str(zeek_bin))
    monkeypatch.setattr(harden, "ZEEK_FOLDERS", (str(tmp_path / "zeek" / "python"), str(tmp_path / "zeek" / "zeekctl")))
    monkeypatch.setattr(harden, "COMMAND_DIRS", (str(bins), str(zeek_bin)))
    found, removed = harden.strip()
    assert found == {"libpython3.13", "python3.13-minimal", "jq"} and removed == len(gone)
    assert [p for p in kept if not p.exists()] == [] and [p for p in gone if p.exists()] == []
    assert not (tmp_path / "zeek" / "python").exists() and not (tmp_path / "zeek" / "zeekctl").exists() and bins.is_dir()


def _script():
    return (ROOT / "containers/zeek" / "knight_rows.zeek").read_text(encoding="utf-8")


def test_each_of_the_five_handlers_counts_its_row_on_its_first_line_and_the_last_row_states_that_count():
    """Failed before: the count went up after the row was printed, so a handler
    that failed on the way printed nothing and counted nothing, the stream and the last row agreed, and only the rule on
    standard error caught it. Each of the five handlers now counts on its first line and the last row states that
    count, so the stream holds one row fewer than it states and zeek_v1 refuses it (another-count-of-rows in
    test_run.py). The probe is to show it for real, with a handler made to fail."""
    script = _script()
    handlers = re.findall(r"^event (\w+::log_\w+)\(rec: [\w:]+\)\n\t\{\n\t([^\n]*)\n", script, re.M)
    assert handlers == [(name, "++rows_begun;") for name in
                        ("Conn::log_conn", "DNS::log_dns", "HTTP::log_http", "SSL::log_ssl", "FTP::log_ftp")]
    assert script.count("++rows_begun;") == 5 and "rows_printed" not in script
    assert '"rows\\":", cat(rows_begun), ' in script
    # Each handler hands its row to put, which prints it, so a handler that ends well prints the row it counted.
    assert re.findall(r"^\tput\(\"(\w+)\", ", script, re.M) == ["conn", "dns", "http", "ssl", "ftp"]


def test_a_web_address_written_with_its_host_and_an_at_is_hidden_whole_before_any_cut():
    """Failed before: the script cut an address at its first ? and only then
    looked for an @. Zeek hands the script the address with its `%XX` escapes already read, so http://bob:hunt%3Fer2@host/ came
    as http://bob:hunt?er2@host/; the cut left http://bob:hunt, with no @ and no ?, so the user name and half the
    password left the script, and zeek_v1 could not tell. The script's web_address looks for the @ in the
    whole address first: one that does not begin with one slash alone and holds an @ anywhere is printed as <hidden>,
    and only a path is cut at its ?. That covers three more forms (%2F, the u:p@host:443 of an HTTP `CONNECT` and
    //u:p@host/). The probe is to run the four through Zeek itself."""
    script = _script()
    body = script[script.index("function web_address(uri: string): string"):]
    body = body[:body.index("\n\t}\n")]
    assert [line.strip() for line in body.splitlines()[2:]] == [
        r"if ( /@/ in uri && /^(\/\/|[^\/])/ in uri )", "return hidden;", r"local parts = split_string1(uri, /\?/);",
        "return parts[0];"]
    # The @ is looked for in the address Zeek handed over, before the cut, and the row holds what web_address returns.
    assert body.index("/@/ in uri") < body.index("split_string1(uri,")
    assert "row$uri = web_address(rec$uri);" in script and r"row$uri_query = /\?/ in rec$uri;" in script
    assert "without_userinfo" not in script and "split_string1(rec$uri" not in script
    assert 'const hidden = "<hidden>";' in script


def test_a_difference_of_packets_is_said_as_a_difference_alone_and_the_probes_owed_are_on_the_page():
    """Until a probe shows Zeek counts what the capture's reader counts, a difference of packets
    is not known to be anyone's fault, so its words blame nobody, and the capture page names what it does and the five
    probes owed. Failed before: the words said Zeek did not read the whole recording, and the page said neither."""
    from knight import run

    words = run.ZEEK_PACKETS_DIFFER
    assert "the counts differ" in words and "no row is kept" in words and "did not read" not in words
    page = (ROOT / "docs" / "tools" / "capture.md").read_text(encoding="utf-8")
    for phrase in ("**When the counts differ.**", "`infra_fatal`", "the engagement's next call runs as before", "five probes",
                   "a link type other than Ethernet"):
        assert phrase in page, phrase


def test_the_words_on_a_refusal_of_knights_own_claim_no_more_than_is_known():
    """Failed before: OwnRefusal's docstring said no packet a stranger sends can
    cause any of its refusals, over the same packet count whose comment says it is not known (left); the
    capture page said the run's summary lists a count that differs among Knight's own failures, where `knight run
    --calls` counts there only refused calls and this one failed; and the probes owed named three web-address
    forms, which are four with %3F."""
    from knight import run

    doc = " ".join(run.OwnRefusal.__doc__.split())
    assert "no packet a stranger sends can cause" not in doc and "no packet a stranger sends is known to cause" in doc
    assert "are not known to be anyone's doing" in doc
    page = " ".join((ROOT / "docs" / "tools" / "capture.md").read_text(encoding="utf-8").split())
    assert "the run's summary lists it" not in page
    for phrase in ("`knight run --calls` counts it under failed and nothing more", "`knight ci` lists it with its class",
                   "with `harness` as its failure", "The four web-address forms that carried a password, one with `%3F` among them"):
        assert phrase in page, phrase
