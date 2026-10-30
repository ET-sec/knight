"""The root-owned anchor, read side (step 3B/2): /etc/knight/anchor.toml is read only when root owns it and every folder above it, and only when Knight understands every line.

Each test here failed before step 3B/2: the module `knight.anchor` did not exist.
"""

from __future__ import annotations

import hashlib
import os
import re
import tomllib
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization

import anchorfix
from knight import anchor, cli, doctor, passkey, paths, scope

ROOT = Path(__file__).resolve().parents[1]


# --- the root check ------------------------------------------------------------------------------


def test_no_anchor_installed_reads_none(tmp_path, monkeypatch):
    monkeypatch.setattr(anchor, "anchor_path", lambda: tmp_path / "etc-knight" / "anchor.toml")
    assert anchor.load() is None


def test_an_anchor_that_is_not_root_owned_is_refused(tmp_path, monkeypatch):
    path = anchorfix.install(tmp_path, monkeypatch, anchorfix.text(paths.home()))
    monkeypatch.setattr(anchor, "ROOT_UID", os.getuid() + 1)
    with pytest.raises(anchor.AnchorError, match=re.escape(f"{path} is not owned by root")):
        anchor.load()


@pytest.mark.parametrize("mode", [0o664, 0o646, 0o666])
def test_an_anchor_anyone_can_write_is_refused(tmp_path, monkeypatch, mode):
    path = anchorfix.install(tmp_path, monkeypatch, anchorfix.text(paths.home()))
    path.chmod(mode)
    with pytest.raises(anchor.AnchorError, match=re.escape(f"{path} is writable by its group or by everyone")):
        anchor.load()


@pytest.mark.parametrize("level", [1, 2])
def test_an_anchor_in_a_folder_anyone_can_write_is_refused(tmp_path, monkeypatch, level):
    # Level 1 is the anchor's own folder; level 2 the one above it, which the administrator file's check never read.
    path = anchorfix.install(tmp_path, monkeypatch, anchorfix.text(paths.home()))
    folder = path.parents[level - 1]
    folder.chmod(0o777)
    try:
        with pytest.raises(anchor.AnchorError, match=re.escape(f"{folder} is writable by its group or by everyone")):
            anchor.load()
    finally:
        folder.chmod(0o755 if level == 1 else 0o700)


@pytest.mark.skipif(os.getuid() == 0, reason="as root every folder up to / is this user's")
def test_the_walk_reaches_the_root_folder_when_nothing_stops_it(tmp_path, monkeypatch):
    # With no stop set, as on a real machine, a folder above the test's own that this user does not own is found:
    # the walk goes past pytest's folders, which this user owns, to one root owns, which the stand-in does not.
    anchorfix.install(tmp_path, monkeypatch, anchorfix.text(paths.home()))
    monkeypatch.setattr(anchor, "STOP_AT", None)
    with pytest.raises(anchor.AnchorError, match="is not owned by root") as exc:
        anchor.load()
    named = Path(str(exc.value).split(" is not owned by root")[0].removeprefix("refusing the anchor: "))
    assert named in Path(os.path.realpath(tmp_path)).parents


def test_an_anchor_that_is_a_link_is_refused(tmp_path, monkeypatch):
    real = anchorfix.install(tmp_path, monkeypatch, anchorfix.text(paths.home()))
    link = real.parent / "linked.toml"
    link.symlink_to(real)
    monkeypatch.setattr(anchor, "anchor_path", lambda: link)
    with pytest.raises(anchor.AnchorError, match=re.escape(f"{link} is a symbolic link")):
        anchor.load()


def test_an_anchor_that_is_not_a_regular_file_is_refused(tmp_path, monkeypatch):
    path = anchorfix.install(tmp_path, monkeypatch, anchorfix.text(paths.home()))
    path.unlink()
    path.mkdir(mode=0o755)
    with pytest.raises(anchor.AnchorError, match=re.escape(f"{path} is not a regular file")):
        anchor.load()


def test_a_linked_folder_is_checked_where_it_really_is(tmp_path, monkeypatch):
    # /etc is a link to /private/etc on macOS: the folders are checked by their real path, so a link to a folder anyone
    # can write does not pass as the root-owned one it names.
    path = anchorfix.install(tmp_path, monkeypatch, anchorfix.text(paths.home()))
    open_folder = tmp_path / "open"
    open_folder.mkdir()
    real = open_folder / "etc-knight"
    path.parent.rename(real)
    (tmp_path / "etc-knight").symlink_to(real)
    open_folder.chmod(0o777)
    try:
        with pytest.raises(anchor.AnchorError, match=re.escape(f"{os.path.realpath(open_folder)} is writable by its group or by everyone")):
            anchor.load()
    finally:
        open_folder.chmod(0o755)
    assert anchor.load() is not None


# --- the file Knight understands ------------------------------------------------------------------


def test_a_sound_anchor_reads_every_field(tmp_path, monkeypatch):
    anchorfix.install(tmp_path, monkeypatch, anchorfix.text("/srv/knight-state"))
    got = anchor.load()
    assert got is not None
    assert got.state == Path("/srv/knight-state")
    assert got.operator_keys == (anchorfix.KEY,)
    assert got.admin is False
    assert got.attestation_roots == ("7" * 64,)
    assert got.pins == {"cacert.pem": "1" * 64}
    assert got.toolchain == anchor.Toolchain(opa="5" * 64, site_files=(f"__editable__.knight-0.0.1.pth:{'6' * 64}",))
    (one,) = got.approvers
    assert one == anchor.Approver(credential_id="AbCdEf0123456789-_AbCdEf0123456789-_AbCdEf01234", name="laptop",
                                  key_sha256="9" * 64, alg=-7, synced=True, attestation="none")


@pytest.mark.parametrize("value, admin", [("true", True), ("false", False)])
def test_the_admin_field_is_read_from_the_anchor(tmp_path, monkeypatch, value, admin):
    # B10: the owner's admin mode lives in the root-owned anchor and nowhere else.
    anchorfix.install(tmp_path, monkeypatch, anchorfix.text(paths.home(), admin=value))
    got = anchor.load()
    assert got is not None and got.admin is admin


def test_two_operator_keys_are_read_during_a_rotation(tmp_path, monkeypatch):
    anchorfix.install(tmp_path, monkeypatch, anchorfix.text(paths.home(), keys=(anchorfix.KEY, anchorfix.OTHER_KEY)))
    got = anchor.load()
    assert got is not None and got.operator_keys == (anchorfix.KEY, anchorfix.OTHER_KEY)


BAD = [
    ("version = 2\n", "version 1"),
    ("version = true\n", "version 1"),
    ('version = "1"\n', "version 1"),
    ("unknown = 1\n", "unknown"),
    ('admin = "yes"\n', "admin is true or false"),
    ("admin = 1\n", "admin is true or false"),
    ('state = "relative/home"\n', "absolute"),
    ("state = 3\n", "absolute"),
    ('attestation_roots = ["abc"]\n', "attestation_roots"),
    ("[operator]\nkeys = []\n", "one or two"),
    (f'[operator]\nkeys = ["{anchorfix.KEY}", "{anchorfix.OTHER_KEY}", "sha256:{"6" * 64}"]\n', "one or two"),
    ('[operator]\nkeys = ["sha1:abc"]\n', "sha256:"),
    (f'[operator]\nkeys = ["{anchorfix.KEY}", "{anchorfix.KEY}"]\n', "twice"),
    (f'[operator]\nkeys = ["{anchorfix.KEY}"]\nother = 1\n', "operator"),
    ("[[approvers]]\nname = \"x\"\n", "approvers"),
    ("[[approvers]]\n" + anchorfix.APPROVER.replace("alg = -7", "alg = -9"), "alg"),
    ("[[approvers]]\n" + anchorfix.APPROVER.replace("alg = -7", "alg = true"), "alg"),
    ("[[approvers]]\n" + anchorfix.APPROVER.replace("synced = true", "synced = 1"), "synced"),
    ("[[approvers]]\n" + anchorfix.APPROVER + "extra = 1\n", "approvers"),
    ("[[approvers]]\n" + anchorfix.APPROVER.replace("9" * 64, "9" * 63), "key_sha256"),
    ("[[approvers]]\n" + anchorfix.APPROVER.replace('"laptop"', '""'), "name"),
    ("[[approvers]]\n" + anchorfix.APPROVER.replace("AbCdEf0123456789-_AbCdEf0123456789-_AbCdEf01234", "not base64url!"), "credential_id"),
    ("[pins]\n\"cacert.pem\" = \"short\"\n", "pins"),
    ("[toolchain]\nopa = \"x\"\n", "toolchain"),
    ("[toolchain]\nsite_files = [\"no-hash\"]\n", "toolchain"),
    ("[toolchain]\npython = \"" + "1" * 64 + "\"\n", "toolchain"),
]


def _bad(case: str) -> str:
    """A whole anchor with one part replaced by `case`, so each refusal comes from that part alone."""
    good = tomllib.loads(anchorfix.text("/srv/knight-state"))
    lines = ["version = 1", 'state = "/srv/knight-state"', f'attestation_roots = ["{"7" * 64}"]']
    tables = {
        "operator": f'[operator]\nkeys = ["{anchorfix.KEY}"]\n',
        "approvers": "[[approvers]]\n" + anchorfix.APPROVER,
        "pins": f"[pins]\n\"cacert.pem\" = \"{'1' * 64}\"\n",
        "toolchain": f"[toolchain]\nopa = \"{'5' * 64}\"\n",
    }
    assert set(good) == {"version", "state", "attestation_roots", "operator", "approvers", "pins", "toolchain"}
    head = case.split("\n", 1)[0]
    if head.startswith("["):
        tables[head.strip("[]")] = case
    else:
        key = head.split("=", 1)[0].strip()
        lines = [line for line in lines if not line.startswith(key + " ")] + [case.strip()]
    return "\n".join(lines) + "\n\n" + "\n".join(tables.values())


@pytest.mark.parametrize("case, why", BAD)
def test_an_anchor_not_fully_understood_is_refused(tmp_path, monkeypatch, case, why):
    path = anchorfix.install(tmp_path, monkeypatch, _bad(case))
    with pytest.raises(anchor.AnchorError) as exc:
        anchor.load()
    assert str(exc.value).startswith(f"{path}: "), exc.value
    assert why in str(exc.value), exc.value


@pytest.mark.parametrize("missing", ["version", "state", "operator"])
def test_an_anchor_missing_a_required_part_is_refused(tmp_path, monkeypatch, missing):
    body = anchorfix.text("/srv/knight-state")
    doc = body.replace("version = 1\n", "") if missing == "version" else body.replace('state = "/srv/knight-state"\n', "") if missing == "state" else body.replace(f'[operator]\nkeys = ["{anchorfix.KEY}"]\n', "")
    assert doc != body
    path = anchorfix.install(tmp_path, monkeypatch, doc)
    with pytest.raises(anchor.AnchorError, match=re.escape(f"{path}: ") + f".*{missing}"):
        anchor.load()


@pytest.mark.parametrize("raw", [b"version = 1\nstate = \"/x\n", b"\xff\xfe"])
def test_an_anchor_that_does_not_parse_is_refused(tmp_path, monkeypatch, raw):
    path = anchorfix.install(tmp_path, monkeypatch, "")
    path.write_bytes(raw)
    with pytest.raises(anchor.AnchorError, match=re.escape(f"cannot read {path}")):
        anchor.load()


def test_a_duplicate_approver_is_refused(tmp_path, monkeypatch):
    path = anchorfix.install(tmp_path, monkeypatch, anchorfix.text("/srv/knight-state") + "\n[[approvers]]\n" + anchorfix.APPROVER.replace('"laptop"', '"phone"'))
    with pytest.raises(anchor.AnchorError, match=re.escape(f"{path}: ") + ".*listed twice"):
        anchor.load()


def test_the_anchor_algorithms_are_the_ones_passkeys_verify():
    assert set(anchor.ALGORITHMS) == set(passkey.ALGORITHMS)


def test_the_anchor_path_default():
    # Read only: the path the code names, never the file. tests/conftest.py points every test at a missing stand-in.
    assert str(anchor.REAL_PATH) == "/etc/knight/anchor.toml"
    assert anchor.anchor_path() != anchor.REAL_PATH


def test_no_test_reads_the_machines_anchor():
    # tests/conftest.py _no_anchor: installing an anchor on this machine must never change what a test sees.
    assert not anchor.anchor_path().exists()
    assert anchor.STOP_AT is not None


# --- the fingerprint -----------------------------------------------------------------------------


def test_the_fingerprint_is_the_sha256_of_the_keys_der_public_key_info(tmp_path):
    scope.generate_key(tmp_path / "op.key", tmp_path / "op.pub")
    key = serialization.load_pem_public_key((tmp_path / "op.pub").read_bytes())
    der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    want = "sha256:" + hashlib.sha256(der).hexdigest()
    assert anchor.fingerprint_file(tmp_path / "op.pub") == want


def test_the_fingerprint_takes_only_an_ed25519_public_key(tmp_path):
    scope.generate_key(tmp_path / "op.key", tmp_path / "op.pub")
    with pytest.raises(anchor.AnchorError, match="not an ed25519 public key"):
        anchor.fingerprint_file(tmp_path / "op.key")
    with pytest.raises(anchor.AnchorError, match="cannot read"):
        anchor.fingerprint_file(tmp_path / "missing.pub")


# --- the knight anchor commands and keygen -----------------------------------------------------------


def test_keygen_prints_the_new_keys_fingerprint(tmp_path, capsys):
    assert cli.main(["scope", "keygen", "--private", str(tmp_path / "op.key"), "--public", str(tmp_path / "op.pub")]) == 0
    out = capsys.readouterr().out
    assert f"fingerprint {anchor.fingerprint_file(tmp_path / 'op.pub')}" in out


def test_anchor_fingerprint_prints_the_keys_fingerprint(tmp_path, capsys):
    scope.generate_key(tmp_path / "op.key", tmp_path / "op.pub")
    assert cli.main(["anchor", "fingerprint", "--pub", str(tmp_path / "op.pub")]) == 0
    assert capsys.readouterr().out.strip() == anchor.fingerprint_file(tmp_path / "op.pub")


def test_anchor_show_prints_what_is_installed(tmp_path, monkeypatch, capsys):
    path = anchorfix.install(tmp_path, monkeypatch, anchorfix.text(paths.home(), admin="true"))
    assert cli.main(["anchor", "show"]) == 0
    out = capsys.readouterr().out
    assert str(path) in out and str(paths.home()) in out and anchorfix.KEY in out
    assert "laptop" in out and "AbCdEf012345" in out and "admin" in out and "true" in out
    assert "cacert.pem" in out and "5" * 64 in out


def test_anchor_show_and_check_with_no_anchor_exit_1(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(anchor, "anchor_path", lambda: tmp_path / "anchor.toml")
    for action in ("show", "check"):
        assert cli.main(["anchor", action]) == 1
        assert f"no anchor at {tmp_path / 'anchor.toml'}" in capsys.readouterr().out


def test_anchor_check_compares_the_state_folder_with_this_machine(tmp_path, monkeypatch, capsys):
    anchorfix.install(tmp_path, monkeypatch, anchorfix.text(paths.home()))
    assert cli.main(["anchor", "check"]) == 0
    assert "state" in capsys.readouterr().out
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "elsewhere"))
    assert cli.main(["anchor", "check"]) == 1
    out = capsys.readouterr().out
    assert str(tmp_path / "elsewhere") in out and "differs" in out


def test_an_unsafe_anchor_is_refused_on_the_command_line(tmp_path, monkeypatch, capsys):
    path = anchorfix.install(tmp_path, monkeypatch, anchorfix.text(paths.home()))
    path.chmod(0o666)
    for action in ("show", "check"):
        assert cli.main(["anchor", action]) == 2
        assert "writable by its group or by everyone" in capsys.readouterr().err


# --- the doctor row ------------------------------------------------------------------------------------


def test_doctor_anchor_row(tmp_path, monkeypatch):
    absent = doctor.anchor()
    assert absent.name == "anchor" and absent.status == doctor.OK and "no anchor" in absent.detail
    path = anchorfix.install(tmp_path, monkeypatch, anchorfix.text(paths.home()))
    sound = doctor.anchor()
    assert sound.status == doctor.OK, sound
    assert "1 operator key" in sound.detail and "1 approver" in sound.detail and str(paths.home()) in sound.detail
    path.chmod(0o666)
    unsafe = doctor.anchor()
    assert unsafe.status == doctor.FAIL and "writable by its group or by everyone" in unsafe.detail
    assert ("machine", "anchor", "anchor") in doctor.ROWS


# --- the repository holds the module to strict typing --------------------------------------------------


def test_the_anchor_module_is_a_security_module():
    import importlib.util

    spec = importlib.util.spec_from_file_location("check_repo", ROOT / "scripts" / "check_repo.py")
    assert spec is not None and spec.loader is not None
    check_repo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(check_repo)
    assert "src/knight/anchor.py" in check_repo.SECURITY_MODULES
    files = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["mypy"]["files"]
    assert "src/knight/anchor.py" in files
