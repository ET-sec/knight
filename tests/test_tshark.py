"""The capture image and its one profile (containers/tshark/, profiles/capture/tshark.yaml), read as files.

The image holds dumpcap alone, built from Wireshark's signed source, and the profile holds the one command
line that records traffic. No test here needs Docker: what the built image does is held by the live capture test. Each
test below failed before: there was no such folder, profile or seccomp file.
"""

from __future__ import annotations

import json
import re
import socket
from pathlib import Path

import pytest
import yaml

import livelab
from knight import estimate, parse, profile, supply

ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT / "profiles" / "capture" / "tshark.yaml"


@pytest.fixture
def dockerfile():
    """Reads the image's Dockerfile when a test asks: its text, and its instructions alone, each on one line, no comment.

    The reader is handed out and not the text, so where the file is missing each test fails by itself, never in its setup.
    """
    def read():
        text = (ROOT / "containers/tshark" / "Dockerfile").read_text(encoding="utf-8")
        return text, [line for line in supply._logical_lines(text) if line and not line.startswith("#")]
    return read


def test_the_profile_holds_the_two_templates_and_no_other_word():
    prof = profile.load("capture", "tshark")
    assert profile.records_traffic(prof.data) and prof.tool_class == "capture" and prof.binary == "/usr/bin/dumpcap"
    assert set(prof.data["argv_by_profile"]) == set(profile.CAPTURE_SNAPLEN)
    for word, argv in prof.data["argv_by_profile"].items():
        assert argv == [profile.CAPTURE_SNAPLEN[word] if a == profile.SNAPLEN else a for a in profile.RECORDING_ARGV], word
    # The harness adds the network and the one capability; the profile names neither.
    assert prof.data["capabilities"] == [] and "network" not in prof.data
    assert prof.output_manifest == {"capture.pcapng": parse.MAX_INPUT} and prof.may_be_empty == frozenset()


@pytest.mark.parametrize("flag", ["-r", "-T", "-V", "-X", "-x", "-P", "-o", "-z", "-Y", "-R", "-2", "-e", "-E", "-G",
                                  "-b", "-D", "-L", "-I", "--ring-buffer", "--list-interfaces", "--monitor-mode", "--process-info", "--temp-dir"])
def test_each_decoding_flag_is_refused_on_the_capture_profile(flag):
    # Twice over: as a word off the one command line, and by the flag list, which stands if that rule is ever changed.
    data = yaml.safe_load(PROFILE.read_text(encoding="utf-8"))
    data["argv_by_profile"]["full"].insert(1, flag)
    with pytest.raises(profile.ProfileError, match="is not the one command line that records traffic"):
        profile.validate(data, "capture", "tshark")
    assert flag.lstrip("-") in {f.lstrip("-") for f in data["forbidden_flags"]}


def test_the_longest_capture_ends_before_the_call_does_and_no_estimate_counts_a_request():
    prof = profile.load("capture", "tshark")
    stops = [int(s.partition(":")[2]) for s in prof.data["inputs"]["stop_after"]["values"]]
    assert stops == sorted(stops) and max(stops) + 60 <= prof.timeout_seconds
    job = {"rank": 1, "key": "k", "target": "10.20.0.5", "inputs": {"sensor": "sensor-a", "keep": "full", "stop_after": "duration:600"}}
    made = estimate._job(job, prof, prof.values(job["inputs"]), rate=50)
    assert (made["requests"], made["seconds"], made["capped_by_timeout"]) == (0, 600, False)


def test_the_image_holds_dumpcap_and_the_wrapper_and_no_other_part_of_wireshark(dockerfile):
    text, lines = dockerfile()
    final = lines[max(n for n, line in enumerate(lines) if line.startswith("FROM ")):]
    assert [line for line in final if line.startswith("COPY ")] == [
        "COPY --from=build /out/usr/bin/dumpcap /usr/bin/dumpcap",
        "COPY --from=wrapper --chmod=0555 /out/knight-wrapper /usr/local/bin/knight-wrapper"]
    assert 'ENTRYPOINT ["/usr/bin/dumpcap"]' in final and "USER 65534:65534" in final
    build = next(line for line in lines if "cmake -S" in line)
    # Every program of the release is off by name but dumpcap, the one target built.
    off = set(re.findall(r"-DBUILD_(\w+)=OFF", build))
    assert off >= {"wireshark", "tshark", "rawshark", "sharkd", "editcap", "mergecap", "randpkt", "sshdump", "ciscodump", "androiddump", "udpdump"}
    assert "--target dumpcap" in build and "dumpcap" not in off and "setcap" not in text


def test_dumpcap_is_built_to_drop_its_capability_once_the_interface_is_open(dockerfile):
    # Without libcap dumpcap keeps NET_RAW for the whole run, so the build fails when configure did not find it.
    text, lines = dockerfile()
    build = next(line for line in lines if "cmake -S" in line)
    assert "-DENABLE_CAP=ON" in build and "grep -q '^#define HAVE_LIBCAP 1$' build/config.h" in build
    assert re.search(r"\blibcap-dev=", text) and re.search(r'"libcap2=', text)


def test_the_build_takes_its_source_from_the_verified_file_alone(dockerfile):
    _, lines = dockerfile()
    lock = supply.read_lock("tshark", ROOT)
    (artifact,) = lock["artifacts"]
    assert f"COPY artifacts/{artifact['name']} /src/wireshark.tar.xz" in lines
    assert not [line for line in lines if line.startswith("ADD ") or "http" in line]
    # The base and the Go builder are nmap's, digest for digest, so one bump moves both.
    froms = [line.split(" ")[1] for line in lines if line.startswith("FROM ")]
    nmaps = [line.split(" ")[1] for line in supply._logical_lines((ROOT / "containers/nmap" / "Dockerfile").read_text(encoding="utf-8")) if line.startswith("FROM ")]
    assert froms == nmaps and all(supply.DIGEST_REF.fullmatch(f) for f in froms)


def test_the_capture_seccomp_file_allows_a_packet_and_a_netlink_socket_and_no_other():
    # Failed before: `connect` was gone and every socket family stayed, so sendto with MSG_FASTOPEN
    # opened a TCP connection and a UDP message needed none.
    made = json.loads((ROOT / "sandbox/seccomp" / "tshark-capture.json").read_text(encoding="utf-8"))
    rules = [rule for rule in made["syscalls"] if "socket" in rule["names"] and rule["action"] == "SCMP_ACT_ALLOW"]
    assert [(rule["names"], rule["args"]) for rule in rules] == [(["socket"], [{"index": 0, "value": family, "op": "SCMP_CMP_EQ"}]) for family in (16, 17)]
    assert (int(socket.AF_NETLINK), int(socket.AF_PACKET)) == (16, 17) if hasattr(socket, "AF_PACKET") else True
    # Each rule kept is the default's own, whole.
    default = json.loads((ROOT / "sandbox/seccomp" / "docker-default.json").read_text(encoding="utf-8"))
    assert all(rule in default["syscalls"] for rule in rules) and made["defaultAction"] == "SCMP_ACT_ERRNO"


def test_the_capture_seccomp_file_refuses_a_connection_and_a_trace():
    # The container is on its host's own network with no guard, so a bug in dumpcap must not open or take a connection
    # there. A packet socket needs socket, bind and setsockopt, which stay.
    made = json.loads((ROOT / "sandbox/seccomp" / "tshark-capture.json").read_text(encoding="utf-8"))
    allowed = {name for rule in made["syscalls"] if rule["action"] == "SCMP_ACT_ALLOW" for name in rule["names"]}
    assert not allowed & {"connect", "listen", "accept", "accept4", "sendmmsg", "socketcall", "socketpair", "ptrace", "process_vm_readv", "process_vm_writev", "kcmp", "perf_event_open"}
    assert {"socket", "bind", "setsockopt", "recvfrom", "mmap", "poll", "write"} <= allowed


# --- What the pages say of a capture ------------------------------------------------------------------------
# Each test below failed before: six pages gave the capture lane NET_ADMIN, the capture page called the lane a design
# and showed a profile that never existed, and no limitation said that no guard holds a capture.


def _flat(name: str) -> str:
    return " ".join((ROOT / name).read_text(encoding="utf-8").split())


def test_the_two_pages_say_no_capture_is_to_be_run_while_the_maintainer_has_not_confirmed_it():
    # Failed before: the pages wrote the exception as settled while decision 0007's note says it is not in force.
    # The commit that puts the note in force takes the sentence out of both, and the live test opens with it.
    said = ("The maintainer has not confirmed this exception yet "
            "(decision 0007, the note of 2026-12-22), so no capture is to be run.")
    page = next(line for line in (ROOT / "docs/tools/capture.md").read_text(encoding="utf-8").splitlines() if line.startswith("Status: "))
    row = next(line for line in (ROOT / "docs/engineering/known-gaps.md").read_text(encoding="utf-8").splitlines()
               if line.startswith("| Knight's egress guard does not hold a capture |"))
    want = 1 if livelab.capture_waits() else 0
    assert [page.count(said), row.count(said)] == [want, want]
    assert [_flat(name).count(said) for name in ("docs/tools/capture.md", "docs/engineering/known-gaps.md")] == [want, want]


def test_no_page_gives_the_capture_lane_net_admin():
    for name in ("docs/architecture.md", "docs/concepts/networking.md", "docs/threat-model.md", "docs/tools/README.md", "docs/tools/capture.md"):
        text = _flat(name)
        for stale in ("`NET_ADMIN` for capture", "`NET_ADMIN` only for capture", "with `NET_RAW` and `NET_ADMIN`", "[NET_RAW, NET_ADMIN]", "may also need `NET_ADMIN`"):
            assert stale not in text, (name, stale)
        assert "`NET_RAW`" in text, name


def test_the_capture_page_shows_the_call_the_profile_takes_and_what_it_cannot_show():
    page = _flat("docs/tools/capture.md")
    example = (ROOT / "docs" / "tools" / "capture.md").read_text(encoding="utf-8").split("**Typed action and parsed fields.**", 1)[1].split("```yaml\n", 1)[1].split("```", 1)[0]
    call = yaml.safe_load(example)
    prof = profile.load("capture", "tshark")
    assert set(call["inputs"]) == set(prof.data["inputs"]) and prof.values(call["inputs"])["stop_after"] == call["inputs"]["stop_after"]
    # The record's fields are the parser's own, and the pages promise no login the parser cannot read.
    (record,) = parse.tshark_v1((ROOT / "tests" / "fixtures" / "capture" / "first128.pcapng").read_bytes())
    assert set(call) - {"lane", "tool", "target", "inputs"} <= set(record)
    for phrase in ("its run record says `guarded` is false", "a login is found over FTP and HTTP Basic alone", "Name another host than the machine Knight runs on",
                   "passed in CI on 2026-12-31", "Zeek is class `analyze` and has one too, whose image is taken by its digest", "no Zeek has read a recording yet"):
        assert phrase in page, phrase


def test_the_limitations_say_no_guard_holds_a_capture_and_what_no_test_shows():
    text = _flat("docs/engineering/known-gaps.md")
    for phrase in ("| Knight's egress guard does not hold a capture |", "| A capture has run on no real sensor |",
                   "| Only two kinds of login show in a recording |", "| A capture misses frames that carry a virtual network tag |",
                   "No test shows that the size stop ends a capture", "Knight's in-image wrapper"):
        assert phrase in text, phrase
    defined = (ROOT / "tests" / "test_run.py").read_text(encoding="utf-8")
    for name in ("test_a_capture_call_runs_end_to_end_on_its_sensor", "test_a_capture_that_saw_no_packet_says_it_tested_nothing"):
        assert f"`{name}`" in text and f"\ndef {name}(" in defined, name
