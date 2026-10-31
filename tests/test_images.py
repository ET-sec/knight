"""images.ensure on a Docker daemon that stops answering, and the local scan record and waiver it reads."""

import hashlib
import io
import json
import os
import shutil
import subprocess
import tarfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml

import dockerargv
from knight import audit, container, daemons, decision, doctor, guard, images, imagescan, profile, tools

REPO = Path(__file__).resolve().parents[1]
IMAGE_ID = "sha256:" + "a" * 64
OTHER_ID = "sha256:" + "b" * 64


def _box(tmp_path):
    (tmp_path / "box").mkdir(exist_ok=True)
    (tmp_path / "box" / "Dockerfile").write_text("FROM scratch\n")


def test_inspecting_an_image_on_a_hung_daemon_is_an_image_error(tmp_path, monkeypatch):
    _box(tmp_path)
    calls = []

    def hung(cmd, **kw):
        calls.append((dockerargv.sub(cmd), kw.get("timeout")))
        if kw.get("timeout") is None:
            # A hung daemon never answers, so a call with no time limit would wait forever.
            raise AssertionError(f"docker {dockerargv.sub(cmd)} has no time limit and would hang")
        raise subprocess.TimeoutExpired(cmd, kw["timeout"])

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", hung)
    wanted = images.tag("box", tmp_path)
    with pytest.raises(images.ImageError, match=rf"^inspecting {wanted} took longer than {daemons.INSPECT_SECONDS} seconds; ") as caught:
        images.ensure("box", tmp_path, daemon=daemons.lanes())
    assert isinstance(caught.value.__cause__, subprocess.TimeoutExpired)
    assert calls == [("image", daemons.INSPECT_SECONDS)]


def test_a_folder_that_moved_since_its_hash_was_bound_is_never_built(tmp_path, monkeypatch):
    _box(tmp_path)
    bound = images.build_ref("box", images.source_sha256("box", tmp_path))
    (tmp_path / "box" / "Dockerfile").write_text("FROM scratch\nLABEL edited=1\n")
    monkeypatch.setattr(images.subprocess, "run", lambda cmd, **kw: pytest.fail(f"docker {dockerargv.sub(cmd)} ran for a moved folder"))
    with pytest.raises(images.SourceMoved, match=r"^build folder box changed after the call's exec_sha256 was taken: it hashes to [0-9a-f]{12} now"):
        images.ready("box", tmp_path, daemon=daemons.lanes(), bound=bound)
    with pytest.raises(images.SourceMoved):
        images.ensure("box", tmp_path, daemon=daemons.lanes(), bound=bound)


def _tree(path):
    return {str(f.relative_to(path)): f.read_bytes() for f in sorted(path.rglob("*")) if f.is_file()}


@pytest.mark.parametrize("edit_at", ["inspect", "build"])
def test_docker_builds_exactly_the_bytes_the_bound_hash_covers(tmp_path, monkeypatch, edit_at):
    # The operator saves a Dockerfile edit after the bound check: while Knight asks the daemon for the image, or while
    # Docker reads the build context. The image under the old tag and label is never built from the edited bytes.
    _box(tmp_path)
    original = _tree(tmp_path / "box")
    full = images.source_sha256("box", tmp_path)
    builds = []

    def edit():
        (tmp_path / "box" / "Dockerfile").write_text("FROM scratch\nLABEL planted=1\n")

    def fake(cmd, **kw):
        args = dockerargv.args(cmd)
        if args[:2] == ["image", "inspect"]:
            if edit_at == "inspect":
                edit()
            return subprocess.CompletedProcess(cmd, 1, "", "Error: No such image\n")
        if args[0] == "build":
            if edit_at == "build":
                edit()
            # What Docker reads from the context it was given, and the label it puts on the image.
            builds.append((_tree(Path(args[-1])), args[args.index("--label") + 1]))
            return subprocess.CompletedProcess(cmd, 0, "sha256:" + "c" * 64 + "\n", "")
        raise AssertionError(f"unexpected docker {args}")

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", fake)
    bound = images.build_ref("box", full)
    if edit_at == "inspect":
        with pytest.raises(images.SourceMoved, match=rf"^build folder box changed after its hash was taken: the copy Knight builds from hashes to [0-9a-f]{{12}}, not {full[:12]}"):
            images.ready("box", tmp_path, daemon=daemons.lanes(), bound=bound)
        assert builds == []
    else:
        assert images.ready("box", tmp_path, daemon=daemons.lanes(), bound=bound) == f"knight-box:{full[:16]}"
        assert builds == [(original, f"knight.src={full}")]


def test_the_guard_passes_a_moved_folder_through_as_itself(monkeypatch):
    # run.py refuses a moved folder as policy, and any other guard build failure as Knight's own, so the guard keeps the class.
    monkeypatch.setattr(images, "ensure", lambda *a, **k: (_ for _ in ()).throw(images.SourceMoved("moved")))
    with pytest.raises(images.SourceMoved, match="^moved$"):
        guard.ensure_image(daemon=daemons.lanes(), bound="build:guard@" + "0" * 64)


def _folder_with(root, files):
    (root / "box").mkdir(parents=True)
    (root / "box" / "Dockerfile").write_bytes(b"FROM scratch\n")
    for rel, body in files.items():
        (root / "box" / rel).write_bytes(body)
    return root / "box"


def test_two_folders_whose_old_concatenations_match_hash_apart(tmp_path):
    # The old hash took each file as path, NUL, content, NUL with no lengths, so a file whose content holds NUL bytes
    # could carry what reads as the next file's path and content. A swapped folder built that way kept the tag, the
    # label and the build ref of the folder a call was bound to.
    one = _folder_with(tmp_path / "one", {"a": b"x\0b\0y"})
    two = _folder_with(tmp_path / "two", {"a": b"x", "b": b"y"})

    def old(path):
        return b"".join(str(f.relative_to(path)).encode() + b"\0" + f.read_bytes() + b"\0" for f in sorted(path.rglob("*")) if f.is_file())

    assert _tree(one) != _tree(two)
    assert old(one) == old(two)
    assert images.source_sha256("box", tmp_path / "one") != images.source_sha256("box", tmp_path / "two")


def test_the_folder_hash_of_a_fixed_folder_is_pinned(tmp_path):
    # A change to how the folder is encoded renames every image Knight builds and moves every bound exec_sha256.
    _folder_with(tmp_path, {"run.sh": b"#!/bin/sh\necho ok\n"})
    assert images.source_sha256("box", tmp_path) == "6434151301ae1181d6571cb6314ab4ddc295229b0895ddf8e10e15baaf6e37d2"


# --- the local scan record and the waiver ---------------------------------------------------------------


def _built(tmp_path, monkeypatch, image_id=IMAGE_ID):
    """A daemon that already holds the box image under its full hash, with `image_id` as its id; nothing builds.
    With `image_id` None the daemon answers that it has no such image when asked for its id."""
    _box(tmp_path)
    full = images.source_sha256("box", tmp_path)
    seen = []

    def fake(cmd, **kw):
        args = dockerargv.args(cmd)
        seen.append(args)
        assert kw.get("timeout"), f"docker {args} has no time limit"
        if args[:2] == ["image", "inspect"] and args[3] == "{{.Id}}":
            if image_id is None:
                return subprocess.CompletedProcess(cmd, 1, "", "Error: No such image\n")
            return subprocess.CompletedProcess(cmd, 0, image_id + "\n", "")
        if args[:2] == ["image", "inspect"]:
            return subprocess.CompletedProcess(cmd, 0, full + "\n", "")
        raise AssertionError(f"unexpected docker {args}")

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", fake)
    return seen


def _home():
    return Path(os.environ["KNIGHT_HOME"])


def _finding(vid, severity):
    return {"id": vid, "severity": severity, "url": f"https://nvd.nist.gov/vuln/detail/{vid}", "packages": ["openssl 3.5.4-r0"]}


def _record(image_id=IMAGE_ID, findings=None, scanned="2026-10-25T08:00:00+00:00"):
    path = _home() / "freshness" / f"{image_id.removeprefix('sha256:')}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    found = [_finding("CVE-2026-1", "Critical"), _finding("CVE-2026-2", "High")] if findings is None else findings
    path.write_text(json.dumps({"image_id": image_id, "image": "knight-box:x", "scanned": scanned,
                                "grype_version": imagescan.GRYPE_VERSION, "db_built": "2026-10-25T04:00:00Z", "findings": found}))
    return path


def _waiver(image_id=IMAGE_ID, expires=None, reason="the fixed base is not released yet; tracked in issue 67"):
    path = _home() / "waivers" / f"{IMAGE_ID.removeprefix('sha256:')}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    body = {"image_id": image_id, "expires": expires or (datetime.now(UTC) + timedelta(days=7)).isoformat(), "reason": reason}
    path.write_text(json.dumps(body))
    return path


def test_a_flagged_image_is_refused_with_the_finding_count(tmp_path, monkeypatch):
    _built(tmp_path, monkeypatch)
    _record()
    wanted = images.tag("box", tmp_path)
    with pytest.raises(images.ImageError) as caught:
        images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan")
    said = str(caught.value)
    assert said.startswith(f"{wanted} ({IMAGE_ID[:19]}) is refused: its scan of 2026-10-25T08:00:00+00:00 lists 2 fixable Critical or High findings (CVE-2026-1, CVE-2026-2)")
    assert "no waiver" in said and "docs/tool-freshness.md" in said
    assert not audit.chain_path("eng-scan").exists()


def test_a_flagged_image_does_not_stop_tools_build(tmp_path, monkeypatch):
    # Building is how a flagged image gets replaced, so the refusal belongs to the call path alone.
    _built(tmp_path, monkeypatch)
    _record()
    monkeypatch.setattr(tools, "folders", lambda root=None: ["box"])
    assert tools.build(tmp_path, daemon=daemons.lanes()) == [("box", images.tag("box", tmp_path))]


def test_a_dated_waiver_bound_to_the_image_id_lets_it_run_and_is_recorded(tmp_path, monkeypatch):
    _built(tmp_path, monkeypatch)
    _record()
    waiver = _waiver()
    wanted = images.tag("box", tmp_path)
    assert images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan") == wanted
    [entry] = [e for e in audit.read("eng-scan") if e["kind"] == images.WAIVER]
    w = json.loads(waiver.read_text())
    assert entry["data"] == {"image": wanted, "image_id": IMAGE_ID, "findings": 2, "scanned": "2026-10-25T08:00:00+00:00",
                             "expires": w["expires"], "reason": w["reason"], "waiver_sha256": hashlib.sha256(waiver.read_bytes()).hexdigest()}
    # A waiver is spent at image time, while a planned call is checked, so it changes no fact a plan was made from.
    assert images.WAIVER in decision.NO_FACT


def _repo_built(monkeypatch, *names):
    """A daemon that already holds the images of these repository folders, each with IMAGE_ID as its id."""
    full = {images.tag(n): images.source_sha256(n) for n in names}

    def fake(cmd, **kw):
        args = dockerargv.args(cmd)
        assert kw.get("timeout"), f"docker {args} has no time limit"
        if args[:2] == ["image", "inspect"] and args[3] == "{{.Id}}":
            return subprocess.CompletedProcess(cmd, 0, IMAGE_ID + "\n", "")
        if args[:2] == ["image", "inspect"]:
            return subprocess.CompletedProcess(cmd, 0, full[args[4]] + "\n", "")
        raise AssertionError(f"unexpected docker {args}")

    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/docker")
    monkeypatch.setattr(images.subprocess, "run", fake)


def test_the_backend_vets_the_tool_and_guard_images_a_call_asks_for(monkeypatch):
    # Pins behavior: the images a call runs come through container.Docker, and both are refused or waived there.
    _repo_built(monkeypatch, "nmap", "guard")
    _record()
    box = container.Docker(daemons.lanes())
    prof = profile.load("scout", "nmap")
    tool, guard_tag = images.tag("nmap"), images.tag("guard")
    with pytest.raises(images.ImageError, match=rf"^{tool} \({IMAGE_ID[:19]}\) is refused: its scan of "):
        box.image(prof, "eng-x")
    # The guard's refusal reaches run.py as a GuardError, which it already turns into a refused call.
    with pytest.raises(guard.GuardError, match=rf"^cannot build the egress guard: {guard_tag} \({IMAGE_ID[:19]}\) is refused: ") as caught:
        box.guard_image("eng-x")
    assert isinstance(caught.value.__cause__, images.ImageError)
    assert not audit.chain_path("eng-x").exists()
    _waiver()
    assert (box.image(prof, "eng-x"), box.guard_image("eng-x")) == (tool, guard_tag)
    assert [e["data"]["image"] for e in audit.read("eng-x") if e["kind"] == images.WAIVER] == [tool, guard_tag]


@pytest.mark.parametrize("waiver, why", [
    ({"expires": "2026-01-01"}, "expired at 2026-01-01"),
    ({"image_id": OTHER_ID}, f"names {OTHER_ID[:19]}, another image"),
    ({"reason": " "}, "gives no reason"),
    ({"expires": "next week"}, "has no expires date"),
])
def test_an_expired_or_mismatched_waiver_does_not(tmp_path, monkeypatch, waiver, why):
    _built(tmp_path, monkeypatch)
    _record()
    path = _waiver(**waiver)
    with pytest.raises(images.ImageError, match="is refused: ") as caught:
        images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan")
    assert f"the waiver {path} {why}" in str(caught.value)
    assert not audit.chain_path("eng-scan").exists()


def test_an_unscanned_image_runs_and_doctor_says_so(tmp_path, monkeypatch):
    _built(tmp_path, monkeypatch)
    # A record for another image says nothing about this one.
    _record(OTHER_ID)
    wanted = images.tag("box", tmp_path)
    assert images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan") == wanted
    assert not audit.chain_path("eng-scan").exists()
    monkeypatch.setattr(tools, "folders", lambda root=None: ["box"])
    check = doctor.image_scans(tmp_path)
    assert (check.name, check.status) == ("image scans", doctor.WARN)
    assert check.detail == f"no scan record for box ({IMAGE_ID[:19]}); knight tools scan scans it, and until then its calls run unchecked"


def _ago(days):
    return (datetime.now(UTC) - timedelta(days=days)).isoformat()


def test_a_clean_scan_past_fourteen_days_is_stale_in_the_audit_chain_and_in_doctor(tmp_path, monkeypatch):
    # Failed before its fix: a clean record never aged, so a year-old scan kept every call quiet and
    # doctor said every image was fine, though advisories published since were never looked for.
    _built(tmp_path, monkeypatch)
    monkeypatch.setattr(tools, "folders", lambda root=None: ["box"])
    wanted = images.tag("box", tmp_path)
    scanned = _ago(15)
    _record(findings=[], scanned=scanned)
    assert images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan") == wanted
    [entry] = [e for e in audit.read("eng-scan") if e["kind"] == "image_scan_stale"]
    assert entry["data"] == {"image": wanted, "image_id": IMAGE_ID, "scanned": scanned, "max_days": 14}
    # Written while the call's image is made ready, before its claim; it says nothing about the targets.
    assert "image_scan_stale" in decision.NO_FACT
    check = doctor.image_scans(tmp_path)
    assert (check.name, check.status) == ("image scans", doctor.WARN)
    assert check.detail == (f"scan record older than 14 days for box (scanned {scanned}); knight tools scan scans it "
                            "again, and until then its calls run on a scan that misses newer advisories")
    # A scan with no readable time is as stale as an old one.
    _record(findings=[], scanned="yesterday")
    images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan")
    assert len([e for e in audit.read("eng-scan") if e["kind"] == "image_scan_stale"]) == 2


def test_a_clean_scan_within_fourteen_days_runs_quietly_and_doctor_is_ok(tmp_path, monkeypatch):
    # Pins behavior: a recent clean record writes nothing and doctor passes.
    _built(tmp_path, monkeypatch)
    monkeypatch.setattr(tools, "folders", lambda root=None: ["box"])
    _record(findings=[], scanned=_ago(13))
    assert images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan") == images.tag("box", tmp_path)
    assert not audit.chain_path("eng-scan").exists()
    check = doctor.image_scans(tmp_path)
    assert (check.status, check.detail) == (doctor.OK, "every image has a scan record with no fixable Critical or High finding")


def _write_record(body):
    path = _home() / "freshness" / f"{IMAGE_ID.removeprefix('sha256:')}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body if isinstance(body, str) else json.dumps(body))
    return path


GOOD = {"image_id": IMAGE_ID, "scanned": "2026-10-25T08:00:00+00:00", "findings": []}


@pytest.mark.parametrize("body, why", [
    ("{not json", "cannot be read ("),
    ([GOOD], "is not a scan of"),
    ({**GOOD, "image_id": OTHER_ID}, "is not a scan of"),
    ({**GOOD, "findings": "none"}, "is not a scan of"),
    ({**GOOD, "findings": [{"id": "CVE-2026-1"}]}, "is not a scan of"),
    ({**GOOD, "findings": [{"id": 1, "severity": "High"}]}, "is not a scan of"),
], ids=["corrupt-json", "not-an-object", "another-image-id", "findings-not-a-list", "finding-without-severity", "finding-id-not-text"])
def test_a_scan_record_that_cannot_be_trusted_refuses_the_call(tmp_path, monkeypatch, body, why):
    # Pins behavior: a record Knight cannot read as a scan of this image stops the call rather than passing it.
    _built(tmp_path, monkeypatch)
    path = _write_record(body)
    with pytest.raises(images.ImageError, match=r"; run knight tools scan again$") as caught:
        images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan")
    assert str(caught.value).startswith(f"the scan record {path} {why}")
    assert not audit.chain_path("eng-scan").exists()


@pytest.mark.parametrize("body, why", [("{not json", "cannot be read as JSON"), ("[]", "is not a JSON object")])
def test_a_waiver_that_is_not_a_json_object_does_not_apply(tmp_path, monkeypatch, body, why):
    # Pins behavior.
    _built(tmp_path, monkeypatch)
    _record()
    path = _waiver()
    path.write_text(body)
    with pytest.raises(images.ImageError, match="is refused: ") as caught:
        images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan")
    assert f"the waiver {path} {why}" in str(caught.value)
    assert not audit.chain_path("eng-scan").exists()


def test_a_waiver_with_a_bare_date_ends_at_the_start_of_that_day_in_utc():
    # Pins behavior docs/tool-freshness.md states: "expires": "2026-11-30" last applies on 2026-11-29.
    _waiver(expires="2026-11-30")
    assert images.waiver(IMAGE_ID, now=datetime(2026, 11, 29, 23, 59, 59, tzinfo=UTC))[0] is not None
    assert images.waiver(IMAGE_ID, now=datetime(2026, 11, 30, 0, 0, 0, tzinfo=UTC))[1].endswith("expired at 2026-11-30")


def test_an_image_the_daemon_loses_after_it_is_ready_is_refused(tmp_path, monkeypatch):
    # Pins behavior: with records kept, an image whose id cannot be read cannot be vetted, so it does not run.
    _built(tmp_path, monkeypatch, image_id=None)
    _record(OTHER_ID)
    wanted = images.tag("box", tmp_path)
    with pytest.raises(images.ImageError, match=rf"^the Docker daemon has no image {wanted} after it was built or found; run knight tools build$"):
        images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan")


def test_with_no_record_kept_the_image_id_is_never_asked_for(tmp_path, monkeypatch):
    # Pins behavior: an empty freshness folder holds no record, so vet asks the daemon nothing more.
    seen = _built(tmp_path, monkeypatch)
    (_home() / "freshness").mkdir(parents=True)
    assert images.ensure("box", tmp_path, daemon=daemons.lanes(), engagement="eng-scan") == images.tag("box", tmp_path)
    assert [a[3] for a in seen] == ['{{index .Config.Labels "knight.src"}}']


def test_doctor_names_refused_waived_and_unbuilt_images(tmp_path, monkeypatch):
    # Pins behavior: each state doctor reports for the image scans, and which of them is a warning.
    monkeypatch.setattr(tools, "folders", lambda root=None: ["box"])
    _built(tmp_path, monkeypatch)
    _record()
    check = doctor.image_scans(tmp_path)
    assert (check.status, check.detail) == (doctor.WARN, "refused for fixable Critical or High findings with no waiver: box (2); "
                                                         "rebuild them, or see docs/tool-freshness.md for a waiver")
    _waiver()
    check = doctor.image_scans(tmp_path)
    assert (check.status, check.detail) == (doctor.OK, "running under a waiver: box (2)")
    _built(tmp_path, monkeypatch, image_id=None)
    check = doctor.image_scans(tmp_path)
    assert (check.status, check.detail) == (doctor.WARN, "not built yet: box; knight tools build, then knight tools scan")


def test_doctor_warns_when_the_image_scans_cannot_be_read(tmp_path, monkeypatch):
    # Pins behavior: a record that cannot be read and a daemon that cannot be named are each a warning with the reason.
    monkeypatch.setattr(tools, "folders", lambda root=None: ["box"])
    _built(tmp_path, monkeypatch)
    path = _write_record("{not json")
    check = doctor.image_scans(tmp_path)
    assert (check.status, check.detail.startswith(f"cannot read the image scans: the scan record {path} cannot be read (")) == (doctor.WARN, True)

    def no_daemon():
        raise daemons.DaemonError("no docker command line")

    monkeypatch.setattr(doctor.daemons, "lanes", no_daemon)
    check = doctor.image_scans(tmp_path)
    assert (check.status, check.detail) == (doctor.WARN, "cannot read the image scans: no docker command line")


def _tarball(binary=b"#!/bin/sh\necho grype\n"):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tar:
        info = tarfile.TarInfo("grype")
        info.size = len(binary)
        tar.addfile(info, io.BytesIO(binary))
    return out.getvalue()


def test_the_grype_pin_matches_the_freshness_workflow_and_a_tarball_off_the_pin_is_refused(monkeypatch):
    steps = yaml.safe_load((REPO / ".github" / "workflows" / "tool-freshness.yml").read_text())["jobs"]["check"]["steps"]
    env = next(s["env"] for s in steps if s.get("name", "").startswith("Install Grype"))
    assert (env["VERSION"], env["SHA256"]) == (imagescan.GRYPE_VERSION, imagescan.GRYPE_SHA256["linux_amd64"])
    monkeypatch.setattr(imagescan, "platform_name", lambda: "linux_amd64")
    monkeypatch.setattr(imagescan, "_download", lambda url: _tarball())
    with pytest.raises(images.ImageError, match=r"^the Grype download .* has SHA-256 [0-9a-f]{64}, not the pinned "):
        imagescan.grype()
    assert not imagescan.grype_path().exists()


def test_a_scan_writes_the_record_under_the_image_id(tmp_path, monkeypatch):
    seen = _built(tmp_path, monkeypatch)
    saved = []

    def save(cmd, **kw):
        args = dockerargv.args(cmd)
        if args[:2] == ["image", "save"]:
            saved.append(args)
            Path(args[args.index("-o") + 1]).write_bytes(b"tar")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return inspect(cmd, **kw)

    inspect = images.subprocess.run
    monkeypatch.setattr(images.subprocess, "run", save)
    record = {"image_id": IMAGE_ID, "scanned": "2026-10-25T08:00:00+00:00", "grype_version": imagescan.GRYPE_VERSION,
              "db_built": "2026-10-25T04:00:00Z", "findings": [_finding("CVE-2026-2", "High")]}

    class Freshness:
        @staticmethod
        def local_record(target, image_id, grype):
            assert target.startswith("docker-archive:") and target.endswith("image.tar") and image_id == IMAGE_ID
            return dict(record)

    monkeypatch.setattr(imagescan, "freshness", lambda: Freshness)
    monkeypatch.setattr(imagescan, "grype", lambda: "/fake/grype")
    [(folder, wrote)] = imagescan.scan(["box"], tmp_path, daemon=daemons.lanes())
    assert folder == "box"
    assert json.loads((_home() / "freshness" / f"{'a' * 64}.json").read_text()) == wrote == record | {"image": images.tag("box", tmp_path), "folder": "box"}
    assert saved and saved[0][-1] == IMAGE_ID and ["image", "inspect", "--format", "{{.Id}}", images.tag("box", tmp_path)] in seen
