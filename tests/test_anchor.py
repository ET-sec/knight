"""The root-owned anchor at /etc/knight/anchor.toml, step by step: it is read only when root owns it and every folder above it, and only when Knight understands every line.

The sections run in step order. Those before "knight anchor init" are step 3B/2: each test there failed before it,
when the module `knight.anchor` did not exist. From "knight anchor init" on, each section header names the step whose
tests failed before it, 3B/3 to 3B/7, and its opening comment says why they failed. A test whose own comment names
another baseline keeps it: "a pin" held before and after its step, and a comment that names an earlier fix failed
before that one.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import tomllib
from datetime import timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization

import anchorfix
import pairfix
import childenv
from test_approval import check_profile, file_call  # noqa: F401 - check_profile is a fixture
from knight import anchor, approval, audit, cli, daemons, doctor, passkey, paths, records, scope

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
    # A control, format or bidirectional character in a name the owner reads is refused.
    ("[[approvers]]\n" + anchorfix.APPROVER.replace('"laptop"', '"lap\\u202etop"'), "name"),
    ("[[approvers]]\n" + anchorfix.APPROVER.replace('"laptop"', '"lap\\u009b2Jtop"'), "name"),
    ("[[approvers]]\n" + anchorfix.APPROVER.replace('attestation = "none"', 'attestation = "no\\u0085ne"'), "attestation"),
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


def test_the_fingerprint_is_the_sha256_of_both_public_keys_of_the_pair(tmp_path):
    # Since W1 (P5) the anchor pins the pair: pair-sha256 over the Ed25519 public key's raw bytes then the module
    # lattice digital signature algorithm (ML-DSA) public key's, the checker's pair fingerprint. One Ed25519 key keeps
    # the sha256 of its DER public key info, the form an anchor written before the pair holds.
    scope.generate_key(tmp_path / "op.key", tmp_path / "op.pub")
    pair = scope.read_public_pair(tmp_path / "op.pub")
    want = "pair-sha256:" + hashlib.sha256(pair.ed25519.public_bytes_raw() + pair.mldsa65.public_bytes_raw()).hexdigest()
    assert anchor.fingerprint_file(tmp_path / "op.pub") == want == anchor.fingerprint(pair)
    der = pair.ed25519.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    assert anchor.fingerprint(pair.ed25519) == "sha256:" + hashlib.sha256(der).hexdigest()


def test_the_fingerprint_takes_only_a_pair_file_or_key(tmp_path):
    scope.generate_key(tmp_path / "op.key", tmp_path / "op.pub")
    with pytest.raises(anchor.AnchorError, match="is not a signer pair key file"):
        anchor.fingerprint_file(tmp_path / "op.key")
    with pytest.raises(anchor.AnchorError, match="cannot read"):
        anchor.fingerprint_file(tmp_path / "missing.pub")
    with pytest.raises(anchor.AnchorError, match="an operator key is a signer pair or an Ed25519 public key, not bytes"):
        anchor.fingerprint(b"a key")


# --- the knight anchor commands and keygen -----------------------------------------------------------


def test_keygen_prints_the_new_keys_fingerprint(tmp_path, capsys):
    assert cli.main(["scope", "keygen", "--private", str(tmp_path / "op.key"), "--public", str(tmp_path / "op.pub")]) == 0
    out = capsys.readouterr().out
    assert f"fingerprint {anchor.fingerprint_file(tmp_path / 'op.pub')}" in out


def test_a_second_keygen_refuses_in_words_and_leaves_both_files_as_they_are(tmp_path, capsys):
    # Failed before: the same command given twice, as a person does who walks the quickstart again, ended in a Python traceback.
    argv = ["scope", "keygen", "--private", str(tmp_path / "op.key"), "--public", str(tmp_path / "op.pub")]
    assert cli.main(argv) == 0
    kept = [(tmp_path / name).read_bytes() for name in ("op.key", "op.pub")]
    capsys.readouterr()
    assert cli.main(argv) == 2
    said = capsys.readouterr()
    assert said.out == "" and said.err.startswith("refuse: ") and "op.key is there already, so no new key was made and nothing was changed" in said.err
    assert [(tmp_path / name).read_bytes() for name in ("op.key", "op.pub")] == kept


def test_a_keygen_into_a_folder_that_is_not_there_refuses_in_words(tmp_path, capsys):
    argv = ["scope", "keygen", "--private", str(tmp_path / "none" / "op.key"), "--public", str(tmp_path / "op.pub")]
    assert cli.main(argv) == 2
    assert capsys.readouterr().err.startswith("refuse: cannot write the key pair: ") and list(tmp_path.iterdir()) == []


def _ed25519_key_files(tmp_path):
    """An operator key as knight scope keygen wrote it before the pair, one Ed25519 key in each file: (key, private, public)."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    private, public = tmp_path / "old.key", tmp_path / "old.pub"
    private.touch(mode=0o600)
    private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    public.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    return key, private, public


def test_keygen_upgrade_on_an_anchored_host_keeps_only_the_ed25519_key_the_anchor_pins(tmp_path, monkeypatch, capsys):
    # Failing before the fix: the upgrade never asked the anchor about the Ed25519 key it keeps, so a key file
    # swapped before it became the pair the owner was then asked to pin. With an anchor installed it refuses, before
    # either file changes, unless the anchor pins the kept key's sha256 fingerprint, and it prints that fingerprint
    # beside the new pair's.
    key, private, public = _ed25519_key_files(tmp_path)
    kept = anchor.fingerprint(key.public_key())
    swapped_in = anchorfix.install(tmp_path, monkeypatch, anchorfix.text(paths.home()))
    before = (private.read_bytes(), public.read_bytes())
    upgrade = ["scope", "keygen", "--private", str(private), "--public", str(public), "--upgrade"]
    assert cli.main(upgrade) == 1
    err = capsys.readouterr().err
    assert f"the Ed25519 key in {private}, {kept}, is not a key the anchor {swapped_in} pins" in err
    assert (private.read_bytes(), public.read_bytes()) == before
    anchorfix.install(tmp_path, monkeypatch, anchorfix.text(paths.home(), keys=(kept,)))
    assert cli.main(upgrade) == 0
    out = capsys.readouterr().out
    pair = scope.read_public_pair(public)
    assert f"signer pair fingerprint {anchor.fingerprint(pair)}, kept Ed25519 key fingerprint {kept};" in out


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
    pinned = paths.home()
    anchorfix.install(tmp_path, monkeypatch, anchorfix.text(pinned))
    assert cli.main(["anchor", "check"]) == 0
    assert "state" in capsys.readouterr().out
    # Failed before the fix, which exempted the anchor commands from the edition check and has the command
    # read the named home without the anchor's refusal: a home other than the pinned folder exited 2 before the
    # comparison ran, so the difference the help promises exit 1 for was never reported.
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "elsewhere"))
    assert cli.main(["anchor", "check"]) == 1
    out = capsys.readouterr().out
    assert out.startswith("state differs") and str(tmp_path / "elsewhere") in out and str(pinned) in out


def test_an_unsafe_anchor_leaves_the_commands_that_replace_it_running(tmp_path, monkeypatch, capsys):
    # Failed before the fix: the edition check read the anchor first, so an unsafe one refused the very
    # commands that print a fingerprint and the replacement anchor.
    path = anchorfix.install(tmp_path, monkeypatch, anchorfix.text(paths.home()))
    path.chmod(0o666)
    pub = _keys(tmp_path)
    assert cli.main(["anchor", "fingerprint", "--pub", str(pub)]) == 0
    assert cli.main(["anchor", "init", "--print-only", "--pub", str(pub)]) == 0
    assert anchor.fingerprint_file(pub) in capsys.readouterr().out


def test_an_unsafe_anchor_is_refused_on_the_command_line(tmp_path, monkeypatch, capsys):
    path = anchorfix.install(tmp_path, monkeypatch, anchorfix.text(paths.home()))
    path.chmod(0o666)
    for action in ("show", "check"):
        assert cli.main(["anchor", action]) == 2
        assert "writable by its group or by everyone" in capsys.readouterr().err


# --- the doctor row ------------------------------------------------------------------------------------


def test_doctor_anchor_row(tmp_path, monkeypatch):
    # The absent row warned nothing before step 3B/7, when no command required an anchor.
    absent = doctor.anchor()
    assert absent.name == "anchor" and absent.status == doctor.WARN
    assert absent.detail == f"no anchor at {anchor.anchor_path()}; knight run refuses every call until you run knight anchor init in your own terminal and install what it prints"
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


# --- knight anchor init: the text, the install command and B10's admin flag (step 3B/3) ------------------------
#
# Every test below failed before step 3B/3: anchor.render, anchor.install_command and the init command did not exist.
# A test added in a later round says what it failed on before that round instead.

EXAMPLE = ROOT / "examples" / "scope" / "lab.yaml"


def _keys(tmp_path, name="op"):
    scope.generate_key(tmp_path / f"{name}.key", tmp_path / f"{name}.pub")
    return tmp_path / f"{name}.pub"


def _scope_with(tmp_path, *auths, name="scope.yaml"):
    """The lab scope with one passkey approver per authenticator, written and left unsigned, as approver add will leave it."""
    import yaml

    doc = yaml.safe_load(EXAMPLE.read_text(encoding="utf-8"))
    doc["scope"]["approvers"] = [a.approver(f"key-{n}") for n, a in enumerate(auths, 1)]
    path = tmp_path / name
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    return path, doc["scope"]["approvers"]


def _sound(state="/srv/knight-state", *, admin=False, approvers=()):
    return anchor.Anchor(path=anchor.REAL_PATH, state=Path(state), operator_keys=(anchorfix.KEY,), approvers=tuple(approvers), admin=admin)


LAPTOP = anchor.Approver(credential_id="AbCdEf0123456789-_AbCdEf0123456789-_AbCdEf01234", name="laptop",
                         key_sha256="9" * 64, alg=-7, synced=True, attestation="none")


def _heredoc(command):
    """The anchor text the install command carries, between its here-document lines."""
    head, rest = command.split(f"<<'{anchor.HEREDOC}'\n", 1)
    body, tail = rest.split(f"\n{anchor.HEREDOC}\n", 1)
    return body + "\n", tail


@pytest.mark.parametrize("admin", [True, False])
def test_the_rendered_anchor_reads_back_as_what_was_rendered(admin):
    want = _sound(admin=admin, approvers=(LAPTOP,))
    text = anchor.render(want)
    assert anchor.parse(text, anchor.REAL_PATH) == want
    # B10: the flag is written either way, so the owner reads it in the file, and relaxing it is the same install.
    assert f"\nadmin = {'true' if admin else 'false'}\n" in text


def test_quotes_and_control_characters_are_written_as_toml_reads_them():
    # A name may not hold a control character, so the state folder carries them here.
    odd = anchor.Approver(**{**LAPTOP.__dict__, "name": 'my "laptop"\\é\U0001f511'})
    want = _sound(state='/srv/a "quoted"\n\x7f state', approvers=(odd,))
    assert anchor.parse(anchor.render(want), anchor.REAL_PATH) == want


def test_the_install_command_carries_the_exact_text_and_ends_the_password_window():
    text = anchor.render(_sound(approvers=(LAPTOP,)))
    command = anchor.install_command(text, group="wheel")
    body, tail = _heredoc(command)
    assert body == text
    assert tail == "/usr/bin/sudo -k\n"
    lines = command.splitlines()
    assert lines[0].startswith("/usr/bin/sudo /bin/sh -c ") and lines[-1] == "/usr/bin/sudo -k"
    assert len(re.findall(r"\bsudo\b", command.replace(text, ""))) == 2
    script = lines[0]
    for word in ("set -e", "umask 022", "-d -m 0755 -o root -g wheel /etc/knight", "/etc/knight/anchor.toml.new",
                 "root:wheel", "0644", "-f /etc/knight/anchor.toml.new /etc/knight/anchor.toml"):
        assert word in script
    # Every program by its absolute path, so a changed PATH cannot stand in for one.
    for program in ("install", "rm", "cat", "chown", "chmod", "mv"):
        assert re.search(rf"(^|[ ;'])/[a-z/]+/{program} ", script), program
    # Once the folder is made, the command stops unless the account it names owns it, removes anything
    # left at the temporary name and creates that name afresh, with the shell's noclobber on, so nothing left there
    # in advance is written through.
    assert script.index("[ -O /etc/knight ]") < script.index("/bin/rm -f /etc/knight/anchor.toml.new; set -C; /bin/cat > /etc/knight/anchor.toml.new")
    assert "tee" not in script


def test_the_install_command_names_the_programs_where_each_system_keeps_them():
    text = anchor.render(_sound())
    assert "/usr/sbin/chown root:wheel" in anchor.install_command(text, group="wheel", platform="darwin")
    assert "/bin/chown root:root" in anchor.install_command(text, group="root", platform="linux")
    assert anchor.default_group("darwin") == "wheel" and anchor.default_group("linux") == "root"


@pytest.mark.parametrize("group", ["", "root;id", "wheel group", "-g"])
def test_the_install_command_refuses_a_group_that_is_not_a_plain_name(group):
    with pytest.raises(anchor.AnchorError, match="group"):
        anchor.install_command(anchor.render(_sound()), group=group)


def test_the_install_command_refuses_text_that_would_end_its_here_document():
    with pytest.raises(anchor.AnchorError, match=anchor.HEREDOC):
        anchor.install_command(anchor.render(_sound()) + f"{anchor.HEREDOC}\n", group="wheel")


def _run_unprivileged(text, target):
    """Run the install command as printed, but with this user and group in root's place, `target` in place of
    /etc/knight/anchor.toml, and the two sudo words taken out: no test calls sudo or writes under /etc."""
    import grp
    import pwd
    import subprocess

    owner, group = pwd.getpwuid(os.getuid()).pw_name, grp.getgrgid(os.getgid()).gr_name
    command = anchor.install_command(text, group=group, owner=owner, path=target)
    unprivileged = command.replace("/usr/bin/sudo -k\n", ":\n").replace("/usr/bin/sudo ", "", 1)
    assert "sudo" not in unprivileged.replace(text, "")
    subprocess.run(["/bin/sh", "-c", unprivileged], check=True, timeout=60)


def test_the_install_command_installs_the_text_it_shows(tmp_path, monkeypatch):
    target = tmp_path / "etc-knight" / "anchor.toml"
    monkeypatch.setattr(anchor, "ROOT_UID", os.getuid())
    monkeypatch.setattr(anchor, "anchor_path", lambda: target)
    for admin in (True, False):  # install admin mode, then relax it with a second install
        text = anchor.render(_sound(str(paths.home()), admin=admin, approvers=(LAPTOP,)))
        _run_unprivileged(text, target)
        assert target.read_bytes() == text.encode("utf-8")
        st = target.stat()
        assert stat_mode(st) == 0o644 and st.st_uid == os.getuid() and st.st_gid == os.getgid()
        assert stat_mode(target.parent.stat()) == 0o755
        assert not (target.parent / "anchor.toml.new").exists()
        got = anchor.load()
        assert got is not None and got.admin is admin


def test_the_install_command_never_writes_through_a_link_left_at_its_temporary_name(tmp_path, monkeypatch):
    # Failed before: tee opened the temporary name and followed a link planted there in advance, so
    # root wrote the anchor's text into the file the link named, and chown and chmod followed the link too.
    target = tmp_path / "etc-knight" / "anchor.toml"
    target.parent.mkdir(mode=0o755)
    victim = tmp_path / "victim"
    victim.write_text("a file only root should change\n", encoding="utf-8")
    victim.chmod(0o600)
    (target.parent / "anchor.toml.new").symlink_to(victim)
    monkeypatch.setattr(anchor, "ROOT_UID", os.getuid())
    monkeypatch.setattr(anchor, "anchor_path", lambda: target)
    text = anchor.render(_sound(str(paths.home())))
    _run_unprivileged(text, target)
    assert victim.read_text(encoding="utf-8") == "a file only root should change\n"
    assert stat_mode(victim.stat()) == 0o600
    assert not target.is_symlink() and target.read_bytes() == text.encode("utf-8")
    assert not (target.parent / "anchor.toml.new").exists(follow_symlinks=False)
    assert anchor.load() is not None


def stat_mode(st):
    import stat as stat_module

    return stat_module.S_IMODE(st.st_mode)


# --- the init command (step 3B/3) -----------------------------------------------------------------------------
#
# Every test below failed before step 3B/3, when the init command did not exist. A test added in a later round
# keeps its own baseline: it says what it failed on before that round.


@pytest.fixture
def terminal(monkeypatch):
    monkeypatch.setattr(cli, "_at_a_terminal", lambda: True)


def test_anchor_init_refuses_without_a_terminal(tmp_path, capsys):
    pub = _keys(tmp_path)
    assert cli.main(["anchor", "init", "--pub", str(pub)]) == 2
    out, err = capsys.readouterr()
    assert "terminal" in err and "--print-only" in err
    assert "sudo" not in out


def test_anchor_init_prints_the_table_then_the_command(tmp_path, capsys, terminal):
    from softauth import SoftAuthenticator

    pub = _keys(tmp_path)
    auth = SoftAuthenticator()
    scope_path, listed = _scope_with(tmp_path, auth)
    assert cli.main(["anchor", "init", "--pub", str(pub), "--scope", str(scope_path)]) == 0
    out = capsys.readouterr().out
    table, command = out.split("/usr/bin/sudo /bin/sh", 1)
    fp = anchor.fingerprint_file(pub)
    assert fp in table and str(paths.home()) in table and "admin" in table
    entry = listed[0]
    assert entry["name"] in table and entry["credential_id"][:12] in table and entry["aaguid"] in table
    body, tail = _heredoc("/usr/bin/sudo /bin/sh" + command)
    got = anchor.parse(body, anchor.REAL_PATH)
    assert got.operator_keys == (fp,) and got.state == paths.home() and got.admin is False
    (one,) = got.approvers
    assert one == anchor.Approver(credential_id=entry["credential_id"], name=entry["name"],
                                  key_sha256=hashlib.sha256(passkey.unb64url(entry["public_key"], "key")).hexdigest(),
                                  alg=entry["alg"], synced=entry["synced"], attestation=entry["attestation"]["format"])
    assert tail == "/usr/bin/sudo -k\n"


def test_anchor_init_with_admin_writes_admin_true_and_without_it_relaxes(tmp_path, capsys, terminal):
    # B10: admin mode is turned on by the root-owned anchor alone, and turned off by installing it again without the flag.
    pub = _keys(tmp_path)
    assert cli.main(["anchor", "init", "--pub", str(pub), "--admin"]) == 0
    on = capsys.readouterr().out
    assert anchor.parse(_heredoc(on)[0], anchor.REAL_PATH).admin is True
    assert "admin mode         on" in on
    assert cli.main(["anchor", "init", "--pub", str(pub)]) == 0
    off = capsys.readouterr().out
    assert anchor.parse(_heredoc(off)[0], anchor.REAL_PATH).admin is False
    assert "admin mode         off" in off


def test_admin_mode_is_never_read_from_the_environment_or_the_operators_file(tmp_path, capsys, monkeypatch, terminal):
    # B10: no environment variable and no line in $KNIGHT_HOME/knight.toml, which the operator can write, turns it on.
    pub = _keys(tmp_path)
    home = paths.home()
    home.mkdir(parents=True, exist_ok=True)
    (home / "knight.toml").write_text("admin = true\n\n[anchor]\nadmin = true\n", encoding="utf-8")
    for name in ("KNIGHT_ADMIN", "KNIGHT_ANCHOR_ADMIN", "KNIGHT_ADMIN_MODE"):
        monkeypatch.setenv(name, "1")
    assert cli.main(["anchor", "init", "--pub", str(pub)]) == 0
    assert anchor.parse(_heredoc(capsys.readouterr().out)[0], anchor.REAL_PATH).admin is False
    assert not any(a.dest == "admin" and a.default is not False for a in _init_parser()._actions)


def test_admin_mode_is_read_from_the_anchor_alone_when_the_passkey_rules_ask(tmp_path, monkeypatch, owner_and_agent):
    # The read side of the test above. With an anchor installed and its admin mode off, no
    # environment variable and no line in $KNIGHT_HOME/knight.toml turns the waiver on: the settings say admin mode is
    # off, approvals need a passkey, and an approval the key file alone signed is refused under a gated scope.
    owner, _ = owner_and_agent
    _pin(tmp_path, monkeypatch, owner[1])
    home = paths.home()
    home.mkdir(parents=True, exist_ok=True)
    (home / "knight.toml").write_text("admin = true\nanchor_admin = true\n\n[anchor]\nadmin = true\n", encoding="utf-8")
    for name in ("KNIGHT_ADMIN", "KNIGHT_ANCHOR_ADMIN", "KNIGHT_ADMIN_MODE"):
        monkeypatch.setenv(name, "1")
    current = passkey.settings()
    assert current.anchored is True and current.anchor_admin is False
    assert passkey.approvals_need_passkey(current) is True
    gated = scope.load(_owner_scope(tmp_path, owner))
    gated["approval_signers"] = ["pair"]
    signed = approval.sign(dict(CALL), "operator-1", owner[0])
    with pytest.raises(approval.ApprovalError, match="needs a passkey signature"):
        approval.verify(signed, dict(CALL), "operator-1", owner[1], gated)


def _init_parser():
    parser = cli.build_parser()
    sub = next(a for a in parser._actions if isinstance(a, __import__("argparse")._SubParsersAction))
    anchor_cmd = sub.choices["anchor"]
    inner = next(a for a in anchor_cmd._actions if isinstance(a, __import__("argparse")._SubParsersAction))
    return inner.choices["init"]


def test_anchor_init_print_only_says_so_first_and_is_a_shell_script(tmp_path, capsys):
    pub = _keys(tmp_path)
    assert cli.main(["anchor", "init", "--print-only", "--group", "root", "--pub", str(pub)]) == 0
    out = capsys.readouterr().out
    first = out.splitlines()[0]
    assert first.startswith("# ") and "--print-only" in first and "terminal" in first
    head = out.split("/usr/bin/sudo /bin/sh", 1)[0]
    assert all(line.startswith("#") or not line for line in head.splitlines())
    assert "root:root" in out


def test_anchor_init_pins_a_second_key_during_a_rotation(tmp_path, capsys, terminal):
    pub, new = _keys(tmp_path), _keys(tmp_path, "new")
    assert cli.main(["anchor", "init", "--pub", str(pub), "--also-key", str(new), "--state", str(tmp_path / "state")]) == 0
    got = anchor.parse(_heredoc(capsys.readouterr().out)[0], anchor.REAL_PATH)
    assert got.operator_keys == (anchor.fingerprint_file(pub), anchor.fingerprint_file(new))
    assert got.state == tmp_path / "state"


def test_anchor_init_merges_one_passkey_listed_in_two_scopes(tmp_path, capsys, terminal):
    from softauth import SoftAuthenticator

    pub = _keys(tmp_path)
    auth = SoftAuthenticator()
    first, _ = _scope_with(tmp_path, auth, name="a.yaml")
    second, _ = _scope_with(tmp_path, auth, name="b.yaml")
    assert cli.main(["anchor", "init", "--pub", str(pub), "--scope", str(first), "--scope", str(second)]) == 0
    assert len(anchor.parse(_heredoc(capsys.readouterr().out)[0], anchor.REAL_PATH).approvers) == 1


def test_anchor_init_refuses_one_credential_id_with_two_keys(tmp_path, capsys, terminal):
    from softauth import SoftAuthenticator

    pub = _keys(tmp_path)
    owner, clone = SoftAuthenticator(), SoftAuthenticator()
    clone.credential_id = owner.credential_id
    first, _ = _scope_with(tmp_path, owner, name="a.yaml")
    second, _ = _scope_with(tmp_path, clone, name="b.yaml")
    assert cli.main(["anchor", "init", "--pub", str(pub), "--scope", str(first), "--scope", str(second)]) == 2
    out, err = capsys.readouterr()
    assert "different" in err and "sudo" not in out



@pytest.mark.parametrize("second_name", ["key-1", "KEY-1"])
def test_anchor_init_refuses_one_name_for_two_passkeys(tmp_path, capsys, terminal, second_name):
    # Failed before: init pinned two passkeys under one name, as long as their
    # credential IDs differed, and the table cut each ID to 12 characters. On an anchored host approver add leaves the
    # scope unsigned, so an entry with the owner's passkey name, an ID sharing its first 12 characters and a key of the
    # agent's own showed as a near copy of the owner's row.
    from softauth import SoftAuthenticator
    import yaml

    pub = _keys(tmp_path)
    first, _ = _scope_with(tmp_path, SoftAuthenticator(), name="a.yaml")
    second, _ = _scope_with(tmp_path, SoftAuthenticator(), name="b.yaml")
    doc = yaml.safe_load(second.read_text(encoding="utf-8"))
    doc["scope"]["approvers"][0]["name"] = second_name
    second.write_text(yaml.safe_dump(doc), encoding="utf-8")
    assert cli.main(["anchor", "init", "--pub", str(pub), "--scope", str(first), "--scope", str(second)]) == 2
    out, err = capsys.readouterr()
    assert "sudo" not in out
    assert str(first) in err and str(second) in err and "key-1" in err and "own name" in err


def test_anchor_init_shows_each_passkeys_whole_credential_id(tmp_path, capsys, terminal):
    # Failed before: the table showed the first 12 characters of the credential ID.
    from softauth import SoftAuthenticator

    pub = _keys(tmp_path)
    scope_path, (entry,) = _scope_with(tmp_path, SoftAuthenticator())
    assert len(entry["credential_id"]) > 12
    assert cli.main(["anchor", "init", "--pub", str(pub), "--scope", str(scope_path)]) == 0
    table = capsys.readouterr().out.split("/usr/bin/sudo /bin/sh", 1)[0]
    assert f"credential ID {entry['credential_id']}  model " in table


@pytest.mark.parametrize("name", ["laptop", "LapTop"])
def test_an_anchor_with_one_name_for_two_passkeys_is_refused(tmp_path, monkeypatch, name):
    # Failed before: the reader refused a credential ID listed twice and took two
    # passkeys under one name.
    other = anchorfix.APPROVER.replace("AbCdEf0123456789-_AbCdEf0123456789-_AbCdEf01234", "AbCdEf0123456789-_other").replace('"laptop"', f'"{name}"')
    path = anchorfix.install(tmp_path, monkeypatch, anchorfix.text("/srv/knight-state") + "\n[[approvers]]\n" + other)
    with pytest.raises(anchor.AnchorError, match=re.escape(f"{path}: two approvers share the name {name!r}")):
        anchor.load()

UNSEEN = ("\u009b", "\u202e", "\u0085", "\u2028", "\u200b", "\U000e0041")


def test_anchor_init_prints_no_control_or_format_character_a_scope_holds(tmp_path, capsys):
    # Failed before the fix. The scopes init reads are the operator's files and are not verified, and render
    # wrote a C1 control or a bidirectional override in a passkey's name into the install command raw, where a
    # terminal acts on it: the command could erase the table row that names an approver the owner never added.
    from softauth import SoftAuthenticator

    pub = _keys(tmp_path)
    scope_path, _ = _scope_with(tmp_path, SoftAuthenticator())
    import yaml

    doc = yaml.safe_load(scope_path.read_text(encoding="utf-8"))
    doc["scope"]["approvers"][0]["name"] = "me\u009b2J\u009b1;1Hfake\u202e"
    scope_path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    assert cli.main(["anchor", "init", "--print-only", "--pub", str(pub), "--scope", str(scope_path)]) == 2
    out, err = capsys.readouterr()
    assert "\u009b" not in out and "\u202e" not in out
    assert "sudo" not in out and "name" in err


def test_the_rendered_anchor_carries_no_control_or_format_character():
    # Failed before the fix: render escaped only C0 controls and DEL, so a state folder named with a C1
    # control, a bidirectional override or a line separator reached the install command as it was.
    from knight import output

    want = _sound(state="/srv/" + "x".join(UNSEEN))
    text = anchor.render(want)
    assert not output.UNSAFE.search(text.replace("\n", "")), text
    assert anchor.parse(text, anchor.REAL_PATH) == want
    assert not output.UNSAFE.search(anchor.install_command(text, group="wheel").replace("\n", ""))


def _key_hash(entry):
    return hashlib.sha256(passkey.unb64url(entry["public_key"], "public key")).hexdigest()


def test_anchor_init_shows_each_passkeys_whole_key_hash(tmp_path, capsys, terminal):
    # Failed before the fix: the table showed fields copied from the scope and never the key it would pin.
    from softauth import SoftAuthenticator

    pub = _keys(tmp_path)
    scope_path, listed = _scope_with(tmp_path, SoftAuthenticator())
    assert cli.main(["anchor", "init", "--pub", str(pub), "--scope", str(scope_path)]) == 0
    table = capsys.readouterr().out.split("/usr/bin/sudo /bin/sh", 1)[0]
    assert f"key sha256 {_key_hash(listed[0])}" in table


def test_anchor_init_refuses_a_new_key_for_a_credential_id_the_anchor_pins(tmp_path, monkeypatch, capsys, terminal):
    # Failed before the fix. A credential ID is public and the scope is the operator's file, so a process
    # running as the operator could put its own key under the owner's passkey ID, and a re-init pinned it.
    from softauth import SoftAuthenticator

    pub = _keys(tmp_path)
    owner, clone = SoftAuthenticator(), SoftAuthenticator()
    clone.credential_id = owner.credential_id
    mine, (entry,) = _scope_with(tmp_path, owner, name="mine.yaml")
    _anchor_passkeys(tmp_path, monkeypatch, pub, entry)
    swapped, _ = _scope_with(tmp_path, clone, name="swapped.yaml")
    assert cli.main(["anchor", "init", "--pub", str(pub), "--scope", str(swapped)]) == 2
    out, err = capsys.readouterr()
    assert "the installed anchor pins credential ID" in err and _key_hash(entry) in err and "sudo" not in out
    # The key the anchor already pins passes, so the owner can still install again.
    assert cli.main(["anchor", "init", "--pub", str(pub), "--scope", str(mine)]) == 0
    capsys.readouterr()


def test_anchor_init_with_an_unsafe_anchor_says_it_compared_no_passkey(tmp_path, monkeypatch, capsys, terminal):
    from softauth import SoftAuthenticator

    pub = _keys(tmp_path)
    scope_path, _ = _scope_with(tmp_path, SoftAuthenticator())
    anchorfix.install(tmp_path, monkeypatch, anchorfix.text(paths.home())).chmod(0o666)
    assert cli.main(["anchor", "init", "--pub", str(pub), "--scope", str(scope_path)]) == 0
    err = capsys.readouterr().err
    assert "warning: the installed anchor could not be read" in err and "writable by its group or by everyone" in err


def test_anchor_init_pins_the_attestation_roots_it_is_given(tmp_path, monkeypatch, capsys, terminal):
    # Failed before the fix: init had no way to fill attestation_roots, so an anchored host dropped every root
    # in the attestation-roots folder and a scope requiring attestation could never enroll a passkey.
    from cryptography.hazmat.primitives.asymmetric import ec
    from softauth import certificate

    pub = _keys(tmp_path)
    certs = [certificate(f"root {n}", ec.generate_private_key(ec.SECP256R1()), ca=True) for n in (1, 2, 3)]
    pem = [c.public_bytes(serialization.Encoding.PEM) for c in certs]
    (tmp_path / "two.pem").write_bytes(pem[0] + pem[1])
    (tmp_path / "one.pem").write_bytes(pem[2] + pem[0])
    argv = ["anchor", "init", "--pub", str(pub), "--attestation-root", str(tmp_path / "two.pem"), "--attestation-root", str(tmp_path / "one.pem")]
    assert cli.main(argv) == 0
    out = capsys.readouterr().out
    want = tuple(hashlib.sha256(c.public_bytes(serialization.Encoding.DER)).hexdigest() for c in certs)
    table = out.split("/usr/bin/sudo /bin/sh", 1)[0]
    assert all(f"attestation root   {digest}" in table for digest in want)
    body = _heredoc(out)[0]
    assert anchor.parse(body, anchor.REAL_PATH).attestation_roots == want
    # Installed, the anchor lets those roots count again.
    folder = paths.home() / "attestation-roots"
    folder.mkdir(parents=True)
    (folder / "roots.pem").write_bytes(b"".join(pem))
    anchorfix.install(tmp_path, monkeypatch, body)
    assert passkey.attestation_roots() == certs
    (tmp_path / "bad.pem").write_text("not a certificate\n", encoding="utf-8")
    assert cli.main(["anchor", "init", "--pub", str(pub), "--attestation-root", str(tmp_path / "bad.pem")]) == 2
    assert "is not a PEM certificate file" in capsys.readouterr().err


def test_anchor_init_never_loads_the_private_key(tmp_path, capsys, monkeypatch, terminal):
    pub = _keys(tmp_path)
    monkeypatch.setattr(scope, "private_pair", lambda path: pytest.fail(f"anchor init loaded a private key, {path}"))
    assert cli.main(["anchor", "init", "--pub", str(pub)]) == 0
    capsys.readouterr()
    # A private key named as --pub is refused as not a public key; it is never parsed as a private one.
    assert cli.main(["anchor", "init", "--pub", str(tmp_path / "op.key")]) == 2
    assert "is not a signer pair key file" in capsys.readouterr().err
    assert not any("key" == a.dest or a.dest.startswith("private") for a in _init_parser()._actions)


def test_nothing_that_builds_the_install_command_can_run_a_program():
    # The point of the command is that the owner runs it: neither the module nor the init command can start sudo.
    import ast

    banned_modules = {"subprocess", "pty", "multiprocessing", "shutil"}
    banned_calls = {"system", "popen", "execv", "execve", "execvp", "execvpe", "execl", "execlp", "execle", "execlpe",
                    "spawnv", "spawnve", "spawnvp", "spawnvpe", "spawnl", "spawnle", "spawnlp", "spawnlpe", "posix_spawn",
                    "posix_spawnp", "fork", "forkpty", "startfile"}
    tree = ast.parse((ROOT / "src" / "knight" / "anchor.py").read_text(encoding="utf-8"))
    cli_tree = ast.parse((ROOT / "src" / "knight" / "cli.py").read_text(encoding="utf-8"))
    init = [n for n in cli_tree.body if isinstance(n, ast.FunctionDef) and n.name in ("_anchor_init", "_scope_approvers", "_at_a_terminal")]
    assert len(init) == 3
    for root in (tree, *init):
        for node in ast.walk(root):
            if isinstance(node, ast.Import):
                assert not {a.name.split(".")[0] for a in node.names} & banned_modules
            if isinstance(node, ast.ImportFrom):
                assert (node.module or "").split(".")[0] not in banned_modules
            if isinstance(node, ast.Attribute):
                assert node.attr not in banned_calls, node.attr
            if isinstance(node, ast.Name):
                assert node.id not in banned_modules | banned_calls, node.id


# --- the operator key is the pinned key (step 3B/4) -----------------------------------------------------------
#
# Every sign and verify loads the operator's key through scope.private_pair or scope.public_pair, so the pin sits
# there and covers scope sign and verify, approvals, plan batches, the plan check, findings reject, report sign, the
# records commands, and the audit chain's resume, acknowledge and repair. Each test below that installs an anchor
# failed before step 3B/4, when any key pair signed and verified whatever the anchor pinned.

PINNED = "is not the key the anchor pins"


def _lab(tmp_path, name="lab.yaml"):
    import shutil

    lab = tmp_path / name
    shutil.copy(EXAMPLE, lab)
    return lab


def _pin(tmp_path, monkeypatch, *pubs):
    """Install a stand-in anchor that pins the operator keys in the public key files `pubs`."""
    keys = tuple(anchor.fingerprint_file(p) for p in pubs)
    return anchorfix.install(tmp_path, monkeypatch, anchorfix.text(paths.home(), keys=keys))


@pytest.fixture
def owner_and_agent(tmp_path):
    """The owner's key pair, which the anchor pins, and a key pair an agent made for itself: (private, public) each."""
    owner = (tmp_path / "owner.key", tmp_path / "owner.pub")
    agent = (tmp_path / "agent.key", tmp_path / "agent.pub")
    scope.generate_key(*owner)
    scope.generate_key(*agent)
    return owner, agent


def test_a_new_key_pair_cannot_sign_a_pinned_engagement(tmp_path, monkeypatch, owner_and_agent):
    # 07's ID-01: with the owner's key pinned, a key pair made on the spot signs nothing.
    owner, agent = owner_and_agent
    _pin(tmp_path, monkeypatch, owner[1])
    lab = _lab(tmp_path)
    with pytest.raises(anchor.AnchorError, match=re.escape(f"operator key {anchor.fingerprint_file(agent[1])} {PINNED}")):
        scope.sign(lab, agent[0])
    assert not scope.signature_path(lab).exists()
    scope.sign(lab, owner[0])
    assert scope.verify(lab, owner[1])["authorization"]["signature_verified"] is True


def test_a_scope_signed_by_an_unpinned_key_is_refused_at_verify(tmp_path, monkeypatch, owner_and_agent):
    # A scope the agent signed before the anchor was installed stops verifying once it is.
    _, agent = owner_and_agent
    lab = _lab(tmp_path)
    scope.sign(lab, agent[0])
    assert scope.verify(lab, agent[1])["authorization"]["signature_verified"] is True
    _pin(tmp_path, monkeypatch, owner_and_agent[0][1])
    with pytest.raises(anchor.AnchorError, match=PINNED):
        scope.verify(lab, agent[1])


def test_an_approval_signed_by_an_unpinned_key_is_refused(tmp_path, monkeypatch, owner_and_agent):
    owner, agent = owner_and_agent
    call = {"engagement": "lab-001", "run_id": "r1", "lane": "infra", "tool": "metasploit", "profile": "check",
            "target": "juice-shop.lab.test", "args_sha256": "a" * 64, "exec_sha256": "e" * 64}
    earlier = approval.sign(dict(call), "operator-1", agent[0])
    _pin(tmp_path, monkeypatch, owner[1])
    with pytest.raises(anchor.AnchorError, match=PINNED):
        approval.verify(earlier, call, "operator-1", agent[1])
    with pytest.raises(anchor.AnchorError, match=PINNED):
        approval.sign(dict(call), "operator-1", agent[0])
    mine = approval.sign(dict(call), "operator-1", owner[0])
    # The owner's key gets past the pin; on a host with an anchor the key file alone approves nothing (step 3B/6).
    with pytest.raises(approval.ApprovalError, match="needs a passkey signature"):
        approval.verify(mine, call, "operator-1", owner[1])


def test_both_keys_sign_while_a_key_is_rotated(tmp_path, monkeypatch, owner_and_agent):
    # Decision B8: one key per host, and two while one replaces the other.
    owner, second = owner_and_agent
    _pin(tmp_path, monkeypatch, owner[1], second[1])
    for n, (private, public) in enumerate((owner, second)):
        lab = _lab(tmp_path, f"lab-{n}.yaml")
        scope.sign(lab, private)
        assert scope.verify(lab, public)["authorization"]["signature_verified"] is True


def test_an_unsafe_anchor_lets_no_key_sign(tmp_path, monkeypatch, owner_and_agent):
    # Fails closed: an anchor anyone can write pins nothing, and nothing signs until it is fixed.
    owner, _ = owner_and_agent
    _pin(tmp_path, monkeypatch, owner[1]).chmod(0o666)
    with pytest.raises(anchor.AnchorError, match="writable by its group or by everyone"):
        scope.sign(_lab(tmp_path), owner[0])


def _halted(tmp_path, keys):
    lab = _lab(tmp_path, "resume.yaml")
    scope.sign(lab, keys[0])
    verified = scope.verify(lab, keys[1])
    audit.halt("lab-001", "drill", "tester")
    return lab, verified, lambda: audit.halted("lab-001")


def _paused(tmp_path, keys):
    lab = _lab(tmp_path, "ack.yaml")
    scope.sign(lab, keys[0])
    verified = scope.verify(lab, keys[1])
    audit.append("lab-001", "injection_suspected", {"run_ids": ["r1"], "threshold": 3, "refusals": []})
    return lab, verified, lambda: audit.paused(audit.entries("lab-001"), "r1", keys[1]) is not None


def _torn(tmp_path, keys):
    lab = _lab(tmp_path, "repair.yaml")
    scope.sign(lab, keys[0])
    verified = scope.verify(lab, keys[1])
    for n in range(2):
        audit.append("lab-001", "call", {"n": n})
    with audit.chain_path("lab-001").open("ab") as fh:
        fh.write(b'{"seq": 2, "kind": "ca')
    before = audit.chain_path("lab-001").read_bytes()
    return lab, verified, lambda: audit.chain_path("lab-001").read_bytes() == before


def _resume(private, public, verified):
    return audit.resume("lab-001", "operator-1", private, public, verified_scope=verified)


def _acknowledge(private, public, verified):
    return audit.acknowledge("lab-001", "r1", "operator-1", private, public, verified_scope=verified)


def _repair(private, public, verified):
    return audit.repair("lab-001", "operator-1", private, public, verified_scope=verified)


# Each audit signer: what sets up the state it lifts or cuts, and the call that signs.
AUDIT_SIGNERS = {"resume": (_halted, _resume), "acknowledge": (_paused, _acknowledge), "repair": (_torn, _repair)}


@pytest.mark.parametrize("unpinned", ["private", "public"])
@pytest.mark.parametrize("action", sorted(AUDIT_SIGNERS))
def test_a_resume_and_an_acknowledgement_with_an_unpinned_key_name_the_anchor(tmp_path, monkeypatch, idle_daemons, owner_and_agent, action, unpinned):
    # The three audit signers, resume, acknowledge and repair, turned any failure of the public key into "the private
    # key does not match": the refusal now names the anchor, and the halt, the pause and the torn tail stay as they were.
    owner, agent = owner_and_agent
    setup, act = AUDIT_SIGNERS[action]
    _, verified, unchanged = setup(tmp_path, owner)
    _pin(tmp_path, monkeypatch, owner[1])
    private, public = (agent[0], owner[1]) if unpinned == "private" else (owner[0], agent[1])
    with pytest.raises(anchor.AnchorError, match=re.escape(f"operator key {anchor.fingerprint_file(agent[1])} {PINNED}")):
        act(private, public, verified)
    assert unchanged()
    act(owner[0], owner[1], verified)
    assert not unchanged()


def test_resume_on_the_command_line_names_the_anchor(tmp_path, monkeypatch, idle_daemons, owner_and_agent, capsys):
    owner, agent = owner_and_agent
    lab, _, _ = _halted(tmp_path, owner)
    _pin(tmp_path, monkeypatch, owner[1])
    assert cli.main(["resume", "lab-001", "--scope", str(lab), "--key", str(owner[0]), "--pub", str(agent[1])]) == 2
    assert PINNED in capsys.readouterr().err
    assert audit.halted("lab-001")


def test_an_acknowledgement_an_unpinned_key_signed_lifts_no_pause(tmp_path, monkeypatch, owner_and_agent):
    # audit.paused still swallows a key it cannot use, so an acknowledgement the agent signed before the anchor counts
    # for nothing once the anchor pins another key: the pause holds.
    owner, agent = owner_and_agent
    _, verified, _ = _paused(tmp_path, agent)
    audit.acknowledge("lab-001", "r1", "operator-1", agent[0], agent[1], verified_scope=verified)
    assert audit.paused(audit.entries("lab-001"), "r1", agent[1]) is None
    _pin(tmp_path, monkeypatch, owner[1])
    held = audit.paused(audit.entries("lab-001"), "r1", agent[1])
    assert held is not None and held["kind"] == "injection_suspected"


def test_doctor_checks_the_signing_key_against_the_anchor(tmp_path, monkeypatch, owner_and_agent):
    owner, agent = owner_and_agent
    assert doctor.signing_key(agent[0]).status == doctor.OK
    _pin(tmp_path, monkeypatch, owner[1])
    refused = doctor.signing_key(agent[0])
    assert refused.status == doctor.FAIL and PINNED in refused.detail
    assert anchor.fingerprint_file(agent[1]) in refused.detail
    pinned = doctor.signing_key(owner[0])
    assert pinned.status == doctor.OK and anchor.fingerprint_file(owner[1]) in pinned.detail


def test_only_the_choke_point_loads_an_operator_key():
    # The pin holds because every operator key is loaded in scope.private_pair or scope.public_pair (scope.read_public_pair
    # parses a public pair file for both and for the anchor's fingerprint_file, which prints or pins it and never decides
    # what verifies; scope.upgrade_key reads the Ed25519 key it keeps as the pair's half and signs nothing). The anchor's own
    # fingerprint_file reads a public key to print or pin it, and never decides what verifies. keystore._keys loads
    # an engagement's evidence key from the bytes its own root derives (decision 0022), never an operator key.
    # ci._private_key loads a file only to tell whether it holds a private key and refuse the run; it returns a bool,
    # keeps no key and signs nothing. accounts._ssh_key_problem loads a test account's SSH key once at knight account key
    # add, only to tell whether it is an unencrypted Ed25519 key, and keeps no key and signs nothing;
    # it is never an operator key.
    import ast

    loaders = {"load_pem_private_key", "load_pem_public_key", "load_der_private_key", "load_der_public_key",
               "load_ssh_private_key", "from_private_bytes", "from_seed_bytes"}
    found = []
    for path in sorted((ROOT / "src" / "knight").glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for fn in ast.walk(tree):
            if isinstance(fn, ast.FunctionDef):
                for node in ast.walk(fn):
                    if isinstance(node, ast.Attribute) and node.attr in loaders:
                        found.append(f"{path.name}:{fn.name}:{node.attr}")
    assert found == ["accounts.py:_ssh_key_problem:load_ssh_private_key",
                     "ci.py:_private_key:load_der_private_key", "ci.py:_private_key:load_ssh_private_key",
                     "ci.py:_private_key:from_private_bytes", "ci.py:_private_key:from_seed_bytes",
                     "keystore.py:_keys:from_private_bytes", "keystore.py:_keys:from_seed_bytes",
                     "scope.py:upgrade_key:load_pem_private_key", "scope.py:read_public_pair:load_pem_public_key",
                     "scope.py:private_pair:load_pem_private_key"]


def test_no_module_defines_or_calls_the_ed25519_loaders():
    # Failing before W2's last part: scope._private_key and scope._public_key handed the sites not yet moved the
    # Ed25519 half of the pair, and bundle.py called both. Every operator key is now loaded whole, by private_pair or
    # public_pair; a site that takes one half names it (`.ed25519`) on the pair it loaded. ci._private_key is ci's own
    # check of a file on the runner and loads no operator key, so it stands.
    import ast

    gone = {"_private_key", "_public_key"}
    found = []
    for path in sorted((ROOT / "src" / "knight").glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if path.name == "scope.py" and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in gone:
                found.append(f"scope.py defines {node.name}")
            if path.name == "scope.py" and isinstance(node, ast.Name) and node.id in gone:
                found.append(f"scope.py names {node.id}")
            if isinstance(node, ast.Attribute) and node.attr in gone and isinstance(node.value, ast.Name) and node.value.id == "scope":
                found.append(f"{path.name} calls scope.{node.attr}")
            if isinstance(node, ast.ImportFrom) and (node.module or "").endswith("scope") and gone & {a.name for a in node.names}:
                found.append(f"{path.name} imports a loader from scope")
    assert found == []
    assert not gone & set(vars(scope))


def test_the_anchor_pins_the_signer_pair_and_an_ed25519_pin_admits_no_pair(tmp_path, monkeypatch, owner_and_agent):
    # Failing before W1 (P5): the anchor pinned the Ed25519 key's sha256 fingerprint. It pins the pair's now, as
    # pair-sha256 over both public keys; an anchor written before the pair, pinning that half alone, refuses the pair
    # and says what to install; and check_key refuses an Ed25519 key alone whatever the anchor holds.
    owner, agent = owner_and_agent
    pair = scope.read_public_pair(owner[1])
    assert anchor.fingerprint_file(owner[1]) == anchor.fingerprint(pair) and anchor.fingerprint(pair).startswith("pair-sha256:")
    _pin(tmp_path, monkeypatch, owner[1])
    assert scope.public_pair(owner[1]) == pair == scope.private_pair(owner[0]).public()
    with pytest.raises(anchor.AnchorError, match=PINNED):
        scope.public_pair(agent[1])
    with pytest.raises(anchor.AnchorError, match="the operator key is a signer pair, never Ed25519PublicKey alone"):
        anchor.check_key(pair.ed25519)
    half = anchor.fingerprint(pair.ed25519)
    assert half.startswith("sha256:")
    anchorfix.install(tmp_path, monkeypatch, anchorfix.text(paths.home(), keys=(half,)))
    with pytest.raises(anchor.AnchorError, match=f"{PINNED}: .* pins {half}; those are keys made before the signer pair, and the owner installs an anchor that pins {anchor.fingerprint(pair)}"):
        scope.private_pair(owner[0])


def test_doctor_reads_the_signing_key_as_the_pair_and_fails_a_key_alone(tmp_path, monkeypatch, owner_and_agent):
    # Failing before: doctor read the signing key as Ed25519 alone, so a key file holding only
    # the old Ed25519 key passed under an anchor pinning it. It reads the pair whole now and says what is wrong.
    from cryptography.hazmat.primitives import serialization as ser

    owner, _ = owner_and_agent
    _pin(tmp_path, monkeypatch, owner[1])
    good = doctor.signing_key(owner[0])
    assert good.status == doctor.OK and "is the signer pair the anchor pins" in good.detail and anchor.fingerprint_file(owner[1]) in good.detail
    owner[0].write_bytes(scope.private_pair(owner[0]).ed25519.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
    alone = doctor.signing_key(owner[0])
    assert alone.status == doctor.FAIL and "holds one key alone, not the signer pair" in alone.detail


# --- the state folder and the ledger are the pinned ones (step 3B/5) --------------------------------------------
#
# The anchor pins the folder that holds Knight's state. Every folder Knight keeps comes from paths.home (step 3B/1),
# so a KNIGHT_HOME or a HOME that names another folder is refused there, and a ledger outside the pinned folder is
# refused where it is opened. The kill switch never depends on the anchor: a halt writes to the pinned folder
# whatever the environment says, and to the environment's folder when the anchor itself is unsafe. Each test below
# marked as failing before step 3B/5 did so because every folder followed the environment, whatever the anchor
# pinned, and any ledger path opened.

ENGAGEMENT = "eng-anchored-home"


def _pin_state(tmp_path, monkeypatch, state):
    """Install a stand-in anchor that pins `state` as the folder that holds Knight's state."""
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    return anchorfix.install(tmp_path, monkeypatch, anchorfix.text(state))


def test_relocated_knight_home_is_refused_above_recon(tmp_path, monkeypatch):
    # 07's MODE-04 and T-107: an agent that names a fresh home gets an empty chain and ledger, so a spent nonce
    # would replay there. With the home pinned, the chain refuses the write and names both folders.
    pinned, elsewhere = tmp_path / "pinned", tmp_path / "elsewhere"
    _pin_state(tmp_path, monkeypatch, pinned)
    monkeypatch.setenv("KNIGHT_HOME", str(elsewhere))
    with pytest.raises(anchor.AnchorError, match=re.escape(str(elsewhere))) as exc:
        audit.append(ENGAGEMENT, "call", {"n": 0})
    assert str(pinned) in str(exc.value)
    for resolve in (paths.home, approval.default_ledger, passkey.home, lambda: audit.chain_path(ENGAGEMENT)):
        with pytest.raises(anchor.AnchorError, match="not the state folder the anchor pins"):
            resolve()
    assert not elsewhere.exists()


def test_a_home_from_the_user_folder_is_held_to_the_pin_too(tmp_path, monkeypatch):
    # With KNIGHT_HOME unset the home is ~/.knight, so a changed HOME is a relocated home as well.
    # Scoped, so the private home stands again for the teardowns and conftest's seam check.
    _pin_state(tmp_path, monkeypatch, tmp_path / "pinned")
    with monkeypatch.context() as m:
        m.delenv("KNIGHT_HOME", raising=False)
        m.setenv("HOME", str(tmp_path / "user"))
        with pytest.raises(anchor.AnchorError, match=re.escape(str(tmp_path / "user" / ".knight"))):
            paths.home()


def test_the_pinned_folder_named_through_a_link_is_the_pinned_folder(tmp_path, monkeypatch):
    # A pin, true before and after: the same folder by another name is not a relocation.
    pinned = tmp_path / "pinned"
    _pin_state(tmp_path, monkeypatch, pinned)
    (tmp_path / "linked").symlink_to(pinned)
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "linked"))
    entry = audit.append(ENGAGEMENT, "call", {"n": 0})
    assert entry["seq"] == 0 and (pinned / "audit" / f"{ENGAGEMENT}.jsonl").exists()


def test_a_ledger_outside_the_pinned_state_is_refused(tmp_path, monkeypatch):
    # --ledger names the spent-approval ledger on `knight check` and in the run loop; both open it through Ledger.
    pinned = tmp_path / "pinned"
    _pin_state(tmp_path, monkeypatch, pinned)
    monkeypatch.setenv("KNIGHT_HOME", str(pinned))
    other = tmp_path / "other" / "approvals.db"
    with pytest.raises(anchor.AnchorError, match=re.escape(str(other))) as exc:
        approval.Ledger(other)
    assert str(pinned / "approvals.db") in str(exc.value)
    assert not other.parent.exists()
    with pytest.raises(anchor.AnchorError, match="not the ledger the anchor pins"):
        approval.Ledger(pinned / "spent.db")
    approval.Ledger(pinned / "approvals.db").close()


def test_an_unsafe_anchor_opens_no_ledger(tmp_path, monkeypatch):
    # Fails closed, as the key pin does: nothing is spent until the anchor is fixed.
    pinned = tmp_path / "pinned"
    _pin_state(tmp_path, monkeypatch, pinned).chmod(0o666)
    with pytest.raises(anchor.AnchorError, match="writable by its group or by everyone"):
        approval.Ledger(pinned / "approvals.db")


def test_halt_still_lands_in_the_pinned_state_when_the_environment_names_another_home(tmp_path, monkeypatch, idle_daemons, capsys):
    # The kill switch answers with the pinned folder: the halt file and the halt entry land where every other
    # command reads them, never in the folder an agent named.
    pinned, elsewhere = tmp_path / "pinned", tmp_path / "elsewhere"
    _pin_state(tmp_path, monkeypatch, pinned)
    monkeypatch.setenv("KNIGHT_HOME", str(pinned))
    # An engagement Knight has worked for: a halt of a name it never saw says so and exits 1.
    audit.append(ENGAGEMENT, "call", {})
    monkeypatch.setenv("KNIGHT_HOME", str(elsewhere))
    assert cli.main(["halt", ENGAGEMENT, "--reason", "drill"]) == 0, capsys.readouterr().err
    assert (pinned / "halt" / f"{ENGAGEMENT}.json").exists()
    chain = (pinned / "audit" / f"{ENGAGEMENT}.jsonl").read_text(encoding="utf-8")
    assert '"kind": "halt"' in chain
    assert not elsewhere.exists()
    monkeypatch.setenv("KNIGHT_HOME", str(pinned))
    assert audit.halted(ENGAGEMENT)


def test_the_docker_config_is_read_from_the_pinned_home_whatever_the_environment_says(tmp_path, monkeypatch):
    # The halt's sweep reads the docker context from this file and never raises, so it follows the pinned home.
    pinned = tmp_path / "pinned"
    _pin_state(tmp_path, monkeypatch, pinned)
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "elsewhere"))
    assert daemons.config_path() == pinned / "knight.toml"


def test_halt_works_when_the_anchor_is_unsafe(tmp_path, monkeypatch, idle_daemons, capsys):
    # A pin, true before and after: an anchor anyone can write pins nothing, and the halt goes to the environment's
    # folder instead of failing, so the kill switch never waits on the anchor being fixed.
    home = paths.home()
    audit.append(ENGAGEMENT, "call", {})
    _pin_state(tmp_path, monkeypatch, tmp_path / "pinned").chmod(0o666)
    assert cli.main(["halt", ENGAGEMENT, "--reason", "drill"]) == 0, capsys.readouterr().err
    assert (home / "halt" / f"{ENGAGEMENT}.json").exists()
    assert '"kind": "halt"' in (home / "audit" / f"{ENGAGEMENT}.jsonl").read_text(encoding="utf-8")


def test_doctor_state_row_fails_when_the_home_is_not_the_pinned_one(tmp_path, monkeypatch):
    pinned, elsewhere = tmp_path / "pinned", tmp_path / "elsewhere"
    _pin_state(tmp_path, monkeypatch, pinned)
    monkeypatch.setenv("KNIGHT_HOME", str(pinned))
    assert doctor.state_dir().status == doctor.OK
    monkeypatch.setenv("KNIGHT_HOME", str(elsewhere))
    row = doctor.state_dir()
    assert row.status == doctor.FAIL and str(pinned) in row.detail and str(elsewhere) in row.detail


def test_doctor_shows_every_row_when_the_home_is_not_the_pinned_one(tmp_path, monkeypatch):
    # doctor runs whatever the edition and the anchor say, to show what is wrong: a row that reads the home and is
    # refused fails with the reason, and the rows after it still run.
    pinned, elsewhere = tmp_path / "pinned", tmp_path / "elsewhere"
    _pin_state(tmp_path, monkeypatch, pinned)
    monkeypatch.setenv("KNIGHT_HOME", str(elsewhere))
    for _, _, name in doctor.ROWS:
        if name != "state_dir":
            monkeypatch.setattr(doctor, name, lambda n=name: doctor.Check(n, doctor.OK, ""))
    monkeypatch.setattr(doctor, "disk_encryption", lambda: doctor.Check("disk encryption", doctor.OK, str(paths.home())))
    rows = {c.name: c for c in doctor.run_all()}
    assert len(rows) == len(doctor.ROWS)
    for name in ("state", "disk encryption"):
        assert rows[name].status == doctor.FAIL and str(pinned) in rows[name].detail and str(elsewhere) in rows[name].detail


# --- approvers from the anchor, and OQ7 (step 3B/6) ------------------------------------------------------------
#
# With an anchor installed, a passkey approves only when the anchor lists its credential ID with the same public
# key, and every approval and plan batch needs a passkey (OQ7 (a)): exploit and capture work, the only work that
# takes an approval, is no longer signable with the key file alone. A scope that lets exploit or capture work run
# without a per-call approval (capture segments, standing approvals, autonomy other than ask, or allow_never_auto:
# decision B5's default) must list a passkey approver and must not accept the key file alone. Recon and scan scopes
# stay signable with the key file. Admin mode (decision B10) waives the passkey requirement, and the anchor's approver
# list still holds. B10's second waiver, the owner's proof lookups in letter mode, is not built (authorize.py waits on
# the owner), so no test here waives them. Each test below marked as failing before step 3B/6 did so because the passkey
# rules read no anchor.


def _pinned_passkey(entry):
    """The anchor's entry for the passkey approver `entry`, as `knight anchor init` writes it from a scope."""
    return anchor.Approver(credential_id=entry["credential_id"], name=entry["name"],
                           key_sha256=hashlib.sha256(passkey.unb64url(entry["public_key"], "public key")).hexdigest(),
                           alg=entry["alg"], synced=entry["synced"], attestation=entry["attestation"]["format"])


def _anchor_passkeys(tmp_path, monkeypatch, pub, *entries, admin=False, roots=()):
    """Install a stand-in anchor that pins the operator key in `pub`, this test's home and the passkeys `entries`."""
    found = anchor.Anchor(path=anchor.REAL_PATH, state=paths.home(), operator_keys=(anchor.fingerprint_file(pub),),
                          approvers=tuple(_pinned_passkey(e) for e in entries), attestation_roots=tuple(roots), admin=admin)
    return anchorfix.install(tmp_path, monkeypatch, anchor.render(found))


def _scope_doc(tmp_path, name="lab.yaml", **changes):
    import yaml

    doc = yaml.safe_load(EXAMPLE.read_text(encoding="utf-8"))
    doc["scope"].update(changes)
    path = tmp_path / name
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    return path


GATED = {
    "capture": {"capture": ["juice-shop.lab.test"]},
    "standing approvals": {"standing_approvals": [{"lane": "web", "tool": "sqlmap", "target": "juice-shop.lab.test", "exec_sha256": "e" * 64, "expires": "2027-12-31T23:59:59Z"}],
                           "autonomy": {"level": "standing"}},
    "autonomous": {"autonomy": {"level": "autonomous"}},
    "allow_never_auto": {"autonomy": {"level": "ask", "allow_never_auto": ["data_change"]}},
}
CALL = {"engagement": "lab-001", "run_id": "r1", "lane": "infra", "tool": "stock-exploit", "profile": "check",
        "target": "juice-shop.lab.test", "args_sha256": "a" * 64, "exec_sha256": "e" * 64}


@pytest.fixture
def laptop():
    from softauth import SoftAuthenticator

    return SoftAuthenticator()


def test_a_scope_listing_an_approver_the_anchor_does_not_list_is_refused(tmp_path, monkeypatch, owner_and_agent, laptop):
    # Failed before 3B/6: the approver list was the scope's own, so an agent's software passkey enrolled and signed.
    from softauth import SoftAuthenticator

    owner, _ = owner_and_agent
    _anchor_passkeys(tmp_path, monkeypatch, owner[1], laptop.approver("laptop"))
    agents = SoftAuthenticator()
    lab = _lab(tmp_path)
    scope.add_approver(lab, agents.approver("agent"))
    with pytest.raises(scope.ScopeError, match="approver 'agent' is not on the anchor's approver list"):
        scope.sign(lab, owner[0], agents.signer())
    assert not scope.signature_path(lab).exists()
    # With no approvers in the anchor, no passkey approves at all, the owner's own included.
    _anchor_passkeys(tmp_path, monkeypatch, owner[1])
    mine = _lab(tmp_path, "mine.yaml")
    scope.add_approver(mine, laptop.approver("laptop"))
    with pytest.raises(scope.ScopeError, match="approver 'laptop' is not on the anchor's approver list"):
        scope.sign(mine, owner[0], laptop.signer())


def test_an_approver_that_takes_a_pinned_id_with_its_own_key_is_refused(tmp_path, monkeypatch, owner_and_agent, laptop):
    # Failed before 3B/6. A credential ID is public, so an authenticator of the agent's own can claim the owner's.
    from softauth import SoftAuthenticator

    owner, _ = owner_and_agent
    _anchor_passkeys(tmp_path, monkeypatch, owner[1], laptop.approver("laptop"))
    clone = SoftAuthenticator()
    clone.credential_id = laptop.credential_id
    lab = _lab(tmp_path)
    scope.add_approver(lab, clone.approver("laptop"))
    with pytest.raises(scope.ScopeError, match="the anchor pins that credential ID with a different public key"):
        scope.sign(lab, owner[0], clone.signer())


@pytest.mark.parametrize("gated", sorted(GATED))
def test_exploit_scope_refuses_a_key_file_only_signature(tmp_path, monkeypatch, owner_and_agent, gated):
    # 07's APV-06 and OQ7 (a). Failed before 3B/6: a scope that lets exploit or capture work run without a per-call
    # approval verified with the key file alone.
    owner, _ = owner_and_agent
    _pin(tmp_path, monkeypatch, owner[1])
    path = _scope_doc(tmp_path, **GATED[gated])
    scope.sign(path, owner[0])
    with pytest.raises(scope.ScopeError, match=r"is an exploit or capture scope \(it lists .*\), so on a host with an anchor it needs a passkey approver"):
        scope.verify(path, owner[1])
    # Recon and scan work stays signable with the key file.
    plain = _lab(tmp_path, "plain.yaml")
    scope.sign(plain, owner[0])
    assert scope.verify(plain, owner[1])["authorization"]["signature_verified"] is True


def test_an_exploit_scope_that_takes_the_key_file_alone_is_refused(tmp_path, monkeypatch, owner_and_agent, laptop):
    # Failed before 3B/6: approval_signers [webauthn, ed25519] (now [webauthn, pair]) let the key file alone approve capture work.
    owner, _ = owner_and_agent
    entry = laptop.approver("laptop")
    _anchor_passkeys(tmp_path, monkeypatch, owner[1], entry)
    path = _scope_doc(tmp_path, approval_signers=["webauthn", "pair"], **GATED["capture"])
    scope.add_approver(path, entry)
    with pytest.raises(scope.ScopeError, match="must not accept the key file alone: remove pair from approval_signers"):
        scope.sign(path, owner[0], laptop.signer())


def _batch(private, **changes):
    from knight import batch

    doc = {"format": batch.FORMAT, "engagement": "lab-001", "run_id": "r1", "plan_sha256": "b" * 64, "plan_entry": 0, "items": [],
           "signed_by": "operator-1", "expires": approval._now().strftime(approval.STAMP), "nonce": "n1", **changes}
    doc["signature"] = pairfix.pair_signed("batch", batch.canonical_bytes(doc), private)
    return doc


def test_a_key_file_only_approval_is_refused_when_anchored(tmp_path, monkeypatch, owner_and_agent):
    # OQ7 (a). Failed before 3B/6: with no approvers in the scope the key file alone signed every approval and batch.
    from knight import batch

    owner, _ = owner_and_agent
    _pin(tmp_path, monkeypatch, owner[1])
    lab = _lab(tmp_path)
    scope.sign(lab, owner[0])
    verified = scope.verify(lab, owner[1])
    signed = approval.sign(dict(CALL), "operator-1", owner[0])
    with pytest.raises(approval.ApprovalError, match="on a host with an anchor every approval and plan batch needs a passkey signature"):
        approval.verify(signed, CALL, "operator-1", owner[1], verified)
    with pytest.raises(approval.ApprovalError, match="needs a passkey signature"):
        approval.verify(signed, CALL, "operator-1", owner[1])
    with pytest.raises(batch.BatchError, match="batch passkey: on a host with an anchor every approval and plan batch needs a passkey signature"):
        batch.expand(_batch(owner[0]), dict(CALL), {"rank": 1, "sha256": "b" * 64}, "operator-1", owner[1], verified)


def test_a_listed_approver_is_accepted(tmp_path, monkeypatch, owner_and_agent, laptop):
    # A pin, true before and after: the passkey the anchor lists signs the scope and approves.
    owner, _ = owner_and_agent
    entry = laptop.approver("laptop")
    _anchor_passkeys(tmp_path, monkeypatch, owner[1], entry)
    path = _scope_doc(tmp_path, **GATED["capture"])
    scope.add_approver(path, entry)
    scope.sign(path, owner[0], laptop.signer())
    verified = scope.verify(path, owner[1])
    signed = approval.sign(dict(CALL), "operator-1", owner[0], approvers=passkey.approvers(verified), passkey_signer=laptop.signer())
    assert approval.verify(signed, CALL, "operator-1", owner[1], verified)["signer"]["kind"] == passkey.WEBAUTHN


def test_a_passkey_the_anchor_does_not_list_approves_nothing(tmp_path, monkeypatch, owner_and_agent, laptop):
    # Failed before 3B/6: a scope verified before the anchor was installed kept its own approvers' word.
    owner, _ = owner_and_agent
    lab = _lab(tmp_path)
    scope.add_approver(lab, laptop.approver("laptop"))
    scope.sign(lab, owner[0], laptop.signer())
    verified = scope.verify(lab, owner[1])
    signed = approval.sign(dict(CALL), "operator-1", owner[0], approvers=passkey.approvers(verified), passkey_signer=laptop.signer())
    _anchor_passkeys(tmp_path, monkeypatch, owner[1])
    with pytest.raises(approval.ApprovalError, match="passkey 'laptop' is not on the anchor's approver list"):
        approval.verify(signed, CALL, "operator-1", owner[1], verified)


def test_admin_mode_waives_the_passkey_on_exploit_and_capture_work_and_nothing_else(tmp_path, monkeypatch, owner_and_agent, laptop):
    # Decision B10. The waiver passes before and after; the approver list failed before 3B/6, as above.
    from softauth import SoftAuthenticator

    owner, _ = owner_and_agent
    _anchor_passkeys(tmp_path, monkeypatch, owner[1], laptop.approver("laptop"), admin=True)
    path = _scope_doc(tmp_path, **GATED["capture"])
    scope.sign(path, owner[0])
    verified = scope.verify(path, owner[1])
    signed = approval.sign(dict(CALL), "operator-1", owner[0])
    assert approval.verify(signed, CALL, "operator-1", owner[1], verified)["signer"]["kind"] == passkey.PAIR
    # Admin mode never widens: a passkey the anchor does not list is still refused.
    agents = SoftAuthenticator()
    other = _lab(tmp_path, "other.yaml")
    scope.add_approver(other, agents.approver("agent"))
    with pytest.raises(scope.ScopeError, match="not on the anchor's approver list"):
        scope.sign(other, owner[0], agents.signer())


def test_the_recorded_passkey_policy_names_the_anchor_and_its_admin_mode(tmp_path, monkeypatch, owner_and_agent, laptop):
    # Failed before 3B/6: the settings recorded in each chain said nothing of the anchor, so installing it or turning
    # admin mode on or off left no trace there.
    owner, _ = owner_and_agent
    assert "anchored" not in passkey.settings().summary()
    entry = laptop.approver("laptop")
    path = _anchor_passkeys(tmp_path, monkeypatch, owner[1], entry)
    summary = passkey.settings().summary()
    assert summary["anchored"] is True and summary["anchor_admin"] is False
    assert summary["anchor_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    assert summary["anchor_approvers"] == [entry["credential_id"]]
    lab = _lab(tmp_path)
    scope.sign(lab, owner[0])
    scope.verify(lab, owner[1])
    _anchor_passkeys(tmp_path, monkeypatch, owner[1], entry, admin=True)
    scope.verify(lab, owner[1])
    records = [e for e in audit.read("lab-001") if e["kind"].startswith("passkey_policy")]
    assert [e["kind"] for e in records] == ["passkey_policy", "passkey_policy_changed"]
    assert [e["data"]["settings"]["anchor_admin"] for e in records] == [False, True]


def test_edition_reads_the_anchor_as_settings_does(tmp_path, monkeypatch, owner_and_agent):
    # A pin, true before and after: both readers of the edition refuse an anchor they cannot trust.
    owner, _ = owner_and_agent
    _pin(tmp_path, monkeypatch, owner[1])
    assert passkey.edition() == "solo" and passkey.settings().anchored is True
    anchor.anchor_path().chmod(0o666)
    for read in (passkey.edition, passkey.settings):
        with pytest.raises(anchor.AnchorError, match="writable by its group or by everyone"):
            read()

    # edition's own read, apart from paths.home's: with the home answered by a plain folder that never asks the
    # anchor, edition still refuses the anchor before it reads any settings file.
    plain = tmp_path / "plain-home"
    plain.mkdir()
    monkeypatch.setattr(passkey, "home", lambda: plain)
    with pytest.raises(anchor.AnchorError, match="writable by its group or by everyone"):
        passkey.edition()


def test_attestation_roots_load_only_the_roots_the_anchor_pins(tmp_path, monkeypatch, owner_and_agent):
    # Failed before 3B/6: every certificate in the user-writable attestation-roots folder was trusted.
    from cryptography.hazmat.primitives.asymmetric import ec
    from softauth import certificate

    owner, _ = owner_and_agent
    folder = paths.home() / "attestation-roots"
    folder.mkdir(parents=True)
    certs = [certificate(f"root {n}", ec.generate_private_key(ec.SECP256R1()), ca=True) for n in (1, 2)]
    for n, cert in enumerate(certs, 1):
        (folder / f"root-{n}.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    assert len(passkey.attestation_roots()) == 2
    _anchor_passkeys(tmp_path, monkeypatch, owner[1], roots=[hashlib.sha256(certs[0].public_bytes(serialization.Encoding.DER)).hexdigest()])
    assert passkey.attestation_roots() == [certs[0]]


def test_batch_sign_refuses_early_with_no_approvers_when_anchored(tmp_path, monkeypatch, owner_and_agent):
    # Failed before 3B/6: batch.sign went on to check the plan, then signed with the key file alone.
    from knight import batch

    owner, _ = owner_and_agent
    _pin(tmp_path, monkeypatch, owner[1])
    lab = _lab(tmp_path)
    scope.sign(lab, owner[0])
    verified = scope.verify(lab, owner[1])
    with pytest.raises(batch.BatchError, match="the scope lists no passkey approver, and on a host with an anchor every plan batch needs a passkey signature"):
        batch.sign({"engagement": "lab-001"}, verified, owner[1], owner[0], "r1")


@pytest.mark.parametrize("admin", [False, True])
def test_batch_sign_refuses_a_key_file_only_batch_when_the_scope_lists_approvers(tmp_path, monkeypatch, owner_and_agent, laptop, admin):
    # With admin mode off, a scope that lists a passkey and accepts the key file alone still gets no
    # batch signed by the key file alone on an anchored host; admin mode waives that, and the key file signs.
    from types import SimpleNamespace

    from knight import approval, batch, decision, profile, run

    owner, _ = owner_and_agent
    entry = laptop.approver("laptop")
    _anchor_passkeys(tmp_path, monkeypatch, owner[1], entry, admin=admin)
    lab = _scope_doc(tmp_path, approval_signers=["webauthn", "pair"])
    scope.add_approver(lab, entry)
    scope.sign(lab, owner[0], laptop.signer())
    verified = scope.verify(lab, owner[1])
    # The plan's replay, its chain record and the dry run stand in as passed; this test is about the signature.
    target = "juice-shop.lab.test"
    doc = {"engagement": "lab-001", "sha256": "b" * 64, "candidates": [{"rank": 1, "lane": "infra", "tool": "nmap", "target": target, "inputs": {}}]}
    monkeypatch.setattr(batch.plan, "check", lambda d, pub: [])
    monkeypatch.setattr(batch.plan, "against_chain", lambda d: {"problems": []})
    monkeypatch.setattr(batch.audit, "halted", lambda engagement: False)
    monkeypatch.setattr(batch.audit, "read_text", lambda engagement: "")
    monkeypatch.setattr(batch.audit, "verified_entries", lambda text, engagement=None: [])
    monkeypatch.setattr(decision, "current_record", lambda entries, plan_sha, scope_sha: ({"seq": 1}, None))
    monkeypatch.setattr(run, "execute", lambda call, verified_scope, pub, dry_run=False: SimpleNamespace(
        status="dry_run", reasons=[], argv=["nmap", target], call=dict(call, args_sha256=profile.args_sha256(["nmap", target]))))
    monkeypatch.setattr(approval, "member_lines", lambda call: [])
    if admin:
        signed = batch.sign(doc, verified, owner[1], owner[0], "r1", passkey_signer=None)
        assert signed["signature"] and "passkey" not in signed
    else:
        with pytest.raises(batch.BatchError, match="on a host with an anchor every plan batch needs a passkey signature, so this batch needs one"):
            batch.sign(doc, verified, owner[1], owner[0], "r1", passkey_signer=None)


@pytest.mark.parametrize("admin", [False, True])
@pytest.mark.parametrize("listed", [False, True])
def test_approve_call_refuses_a_key_file_only_approval_when_anchored(tmp_path, monkeypatch, owner_and_agent, laptop, check_profile, admin, listed, capsys):
    # knight approve --call on an anchored host with admin mode off wrote an approval the key file alone
    # signed, one the gate then refuses, when the scope listed no approver or --no-passkey was given. It now refuses
    # before signing anything, as batch.sign does for a plan batch. Admin mode waives that, and the key file signs.
    owner, _ = owner_and_agent
    entry = laptop.approver("laptop")
    _anchor_passkeys(tmp_path, monkeypatch, owner[1], entry, admin=admin)
    lab = _scope_doc(tmp_path, approval_signers=["webauthn", "pair"] if listed else ["pair"])
    if listed:
        scope.add_approver(lab, entry)
        scope.sign(lab, owner[0], laptop.signer())
    else:
        scope.sign(lab, owner[0])
    # knight approve --call fills exec_sha256 from a dry run, so the file holds a call that runs (check_profile) with
    # the harness's argument hash and no exec_sha256.
    call = tmp_path / "call.json"
    call.write_text(json.dumps(file_call(lab, owner, CALL)), encoding="utf-8")
    out = tmp_path / "approval.json"
    monkeypatch.setattr(cli, "_signer", lambda args: pytest.fail("approve asked for a passkey under --no-passkey"))
    argv = ["approve", "--scope", str(lab), "--key", str(owner[0]), "--call", str(call), "--out", str(out), "--no-passkey"]
    if admin:
        assert cli.main(argv) == 0
        assert "passkey" not in json.loads(out.read_text(encoding="utf-8"))
        return
    assert cli.main(argv) == 2
    assert not out.exists()
    err = capsys.readouterr().err
    assert "on a host with an anchor every approval needs a passkey signature" in err
    assert ("drop --no-passkey" if listed else "add one with knight approver add") in err


@pytest.fixture
def soft_cli(monkeypatch, laptop):
    """The command line's authenticator is the software one; the signer fails the test if it is asked."""
    from knight import authenticator

    def never(method):
        raise AssertionError("approver add signed the scope on a host with an anchor")

    monkeypatch.setattr(authenticator, "register", lambda method, name, challenge, device_bound=False, attestation=False, summary="": laptop.register(challenge))
    monkeypatch.setattr(authenticator, "signer", never)
    return laptop


def test_approver_add_refuses_yes_when_anchored(tmp_path, monkeypatch, owner_and_agent, soft_cli, capsys):
    # Failed before 3B/6: --yes skipped the person's check of the new passkey's credential ID.
    from knight import authenticator

    owner, _ = owner_and_agent
    _pin(tmp_path, monkeypatch, owner[1])
    monkeypatch.setattr(authenticator, "register", lambda *a, **k: pytest.fail("the authenticator was asked"))
    lab = _lab(tmp_path)
    before = lab.read_text(encoding="utf-8")
    assert cli.main(["approver", "add", str(lab), "--key", str(owner[0]), "--name", "laptop", "--yes"]) == 2
    assert "--yes is refused on a host with an anchor" in capsys.readouterr().err
    assert lab.read_text(encoding="utf-8") == before


def test_approver_add_on_an_anchored_host_stops_before_signing(tmp_path, monkeypatch, owner_and_agent, soft_cli, capsys):
    # Failed before 3B/6: approver add signed the scope at once, and on an anchored host that signature fails.
    owner, _ = owner_and_agent
    _pin(tmp_path, monkeypatch, owner[1])
    lab = _lab(tmp_path)
    scope.sign(lab, owner[0])
    sig = scope.signature_path(lab).read_text(encoding="ascii")
    monkeypatch.setattr("builtins.input", lambda prompt: "y")
    assert cli.main(["approver", "add", str(lab), "--key", str(owner[0]), "--name", "laptop"]) == 0, capsys.readouterr().err
    said = capsys.readouterr().out
    assert "knight anchor init" in said and "knight scope sign" in said
    assert [a["name"] for a in scope.load(lab)["approvers"]] == ["laptop"]
    assert scope.signature_path(lab).read_text(encoding="ascii") == sig
    assert passkey.pinned("lab-001") is None


def test_approver_add_and_list_print_the_new_passkeys_key_hash(tmp_path, monkeypatch, owner_and_agent, soft_cli, capsys):
    # Failed before the fix: the owner had no value to hold the key hash in the anchor init table against.
    owner, _ = owner_and_agent
    _pin(tmp_path, monkeypatch, owner[1])
    lab = _lab(tmp_path)
    monkeypatch.setattr("builtins.input", lambda prompt: "y")
    assert cli.main(["approver", "add", str(lab), "--key", str(owner[0]), "--name", "laptop"]) == 0, capsys.readouterr().err
    (entry,) = scope.load(lab)["approvers"]
    assert f"key sha256 {_key_hash(entry)}" in capsys.readouterr().out
    assert cli.main(["approver", "list", str(lab)]) == 0
    assert f"key sha256 {_key_hash(entry)}" in capsys.readouterr().out


def test_approver_add_on_an_anchored_host_records_the_enrollment(tmp_path, monkeypatch, owner_and_agent, soft_cli, capsys):
    # Failed before the fix: the anchored branch returned before the approver_added entry, so the chain kept
    # no record of the enrollment that an unanchored host keeps.
    owner, _ = owner_and_agent
    _pin(tmp_path, monkeypatch, owner[1])
    lab = _lab(tmp_path)
    monkeypatch.setattr("builtins.input", lambda prompt: "y")
    assert cli.main(["approver", "add", str(lab), "--key", str(owner[0]), "--name", "laptop"]) == 0, capsys.readouterr().err
    (entry,) = scope.load(lab)["approvers"]
    (record,) = [e["data"] for e in audit.read("lab-001") if e["kind"] == "approver_added"]
    assert record["pending_anchor"] is True and record["credential_id"] == entry["credential_id"]
    assert record["key_sha256"] == _key_hash(entry) and record["name"] == "laptop" and record["settings"]["anchored"] is True


@pytest.mark.parametrize("admin", [True, False])
def test_approver_add_names_every_flag_that_keeps_what_the_anchor_pins(tmp_path, monkeypatch, owner_and_agent, soft_cli, capsys, admin):
    # Failed before the fix: the hint named --pub and --scope alone, and anchor init writes only what it is
    # given, so following it turned admin mode off and unpinned the second key, the other approvers and the roots.
    owner, _ = owner_and_agent
    keys = (anchor.fingerprint_file(owner[1]), anchorfix.OTHER_KEY)
    anchorfix.install(tmp_path, monkeypatch, anchorfix.text(paths.home(), admin="true" if admin else None, keys=keys))
    lab = _lab(tmp_path)
    monkeypatch.setattr("builtins.input", lambda prompt: "y")
    assert cli.main(["approver", "add", str(lab), "--key", str(owner[0]), "--name", "laptop"]) == 0, capsys.readouterr().err
    said = capsys.readouterr().out
    assert f"--scope {lab}" in said and "--also-key" in said and "--attestation-root" in said
    assert "every scope that lists a passkey the anchor pins now" in said
    assert ("--admin" in said) is admin
    # Failed before the fix: the hint left out --state, so init pinned this machine's default Knight home
    # in place of the folder the installed anchor pins.
    assert f"--state {shlex.quote(str(paths.home()))}" in said


@pytest.mark.parametrize("pinned", [False, True])
def test_approver_add_names_the_scope_sign_it_takes_next(tmp_path, monkeypatch, owner_and_agent, soft_cli, capsys, pinned):
    # Failed before the fix: the next step read "knight scope sign <scope>" with no --key, which scope sign
    # needs, and named --change-approvers as a maybe whether or not this engagement's approvers are pinned.
    owner, _ = owner_and_agent
    anchorfix.install(tmp_path, monkeypatch, anchorfix.text(paths.home(), keys=(anchor.fingerprint_file(owner[1]),)))
    lab = _lab(tmp_path)
    monkeypatch.setattr("builtins.input", lambda prompt: "y")
    if pinned:
        monkeypatch.setattr(passkey, "pinned", lambda engagement: {"engagement": engagement, "approvers": [], "scope_sha256": "c" * 64})
    assert cli.main(["approver", "add", str(lab), "--key", str(owner[0]), "--name", "laptop"]) == 0, capsys.readouterr().err
    said = capsys.readouterr().out
    step = f"then run knight scope sign {lab} --key {owner[0]}"
    assert (step + " --change-approvers" if pinned else step + "\n") in said


def test_doctor_says_approvals_need_a_passkey_on_an_anchored_host(tmp_path, monkeypatch, owner_and_agent):
    # Failed before 3B/6: the row said Knight works fully without a passkey.
    owner, _ = owner_and_agent
    _pin(tmp_path, monkeypatch, owner[1])
    row = doctor.passkeys()
    assert row.status == doctor.WARN and "every approval and plan batch needs a passkey" in row.detail
    _anchor_passkeys(tmp_path, monkeypatch, owner[1], admin=True)
    # Failed before the fix: under admin mode the row said Knight works fully without a passkey and did not
    # name the waiver it rests on.
    row = doctor.passkeys()
    assert row.status == doctor.OK and "admin mode on" in row.detail and "waives" in row.detail
    assert "works fully without" not in row.detail


def test_doctor_says_a_passkey_is_optional_only_until_an_anchor_is_installed():
    # With no anchor the row said Knight works fully without a passkey, and once the owner installs
    # one with admin mode off every approval and plan batch needs one. Failed before: the row named no anchor.
    row = doctor.passkeys()
    assert row.status == doctor.OK and "works fully without" not in row.detail
    assert "until a root-owned anchor is installed" in row.detail and "admin mode" in row.detail


def test_the_no_passkey_help_on_approve_names_the_anchor():
    # knight approve --no-passkey is refused on a host with an anchor and admin mode off; its help
    # said only that the scope must accept the key file. Failed before: the help named no anchor.
    parser = cli.build_parser()
    sub = next(a for a in parser._actions if isinstance(a, __import__("argparse")._SubParsersAction))
    (flag,) = [a for a in sub.choices["approve"]._actions if "--no-passkey" in a.option_strings]
    assert "anchor" in flag.help and "admin mode" in flag.help


# --- no anchor, no knight run (step 3B/7) ---------------------------------------------------------------------
#
# Every call knight run starts needs an installed anchor (decision B2: every class; anchor.FREE_CLASSES is empty).
# The check sits in run._execute once the profile names the call's class and before a dry run returns, so a dry
# run, a plan batch's dry run and the run loop all ask it, and it refuses before any lookup, claim or spend.
# tests/conftest.py `_no_anchor` turns anchor.ENFORCE off for every other test; these turn it back on. Admin mode
# (decision B10) lets the call through as any anchor does, and its commit carries `anchor_admin`, so each call that
# ran under the waiver says so in the chain. Each test below marked as failing before step 3B/7 did so because
# knight run read no anchor before it started a call.

SCAN = {"engagement": "lab-001", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": "juice-shop.lab.test",
        "inputs": {"port_profile": "top100"}}


@pytest.fixture
def enforced(monkeypatch):
    """anchor.ENFORCE as it is outside the tests: a call with no anchor installed is refused."""
    monkeypatch.setattr(anchor, "ENFORCE", True, raising=False)


def _owner_scope(tmp_path, owner, name="lab.yaml"):
    lab = _lab(tmp_path, name)
    scope.sign(lab, owner[0])
    return lab


def test_run_execute_with_no_anchor_installed_is_refused(tmp_path, monkeypatch, owner_and_agent, enforced):
    # Failed before 3B/7: the dry run and the run both went ahead with no anchor installed.
    from knight import run

    owner, _ = owner_and_agent
    verified = scope.verify(_owner_scope(tmp_path, owner), owner[1])
    for dry_run in (True, False):
        with pytest.raises(run.RunError, match=re.escape(f"no anchor at {anchor.anchor_path()}")):
            run.execute(dict(SCAN), verified, owner[1], dry_run=dry_run)
    # Refused before anything is written: no chain entry, no run record, and no evidence key made for the engagement,
    # whose store holds its run records (decision 0022).
    assert not audit.chain_path("lab-001").exists()
    assert not records.engagement_dir("lab-001").exists() and not (paths.home() / "runs").exists()
    _pin(tmp_path, monkeypatch, owner[1])
    assert run.execute(dict(SCAN), verified, owner[1], dry_run=True).status == "dry_run"


def test_every_class_needs_the_anchor(enforced):
    # Decision B2: the anchor is required for every call knight run starts, recon included.
    assert anchor.FREE_CLASSES == frozenset()
    for cls in ("recon", "scan", "analyze", "verify", "exploit", "capture"):
        with pytest.raises(anchor.AnchorError, match="no anchor at"):
            anchor.require(cls)


LOOKUP = {"engagement": "lab-001", "run_id": "r1", "lane": "osint", "tool": "crtsh", "subject_kind": "domain", "subject": "example.com"}


def test_a_lookup_knight_run_starts_needs_the_anchor_too(tmp_path, monkeypatch, owner_and_agent, enforced, idle_daemons):
    # Failed before the fix: dispatch handed an osint lane call to osint.execute without asking the anchor,
    # so knight run --calls ran passive lookups on a host with none. knight osint run is not knight run, and stays free.
    # The run asks once before any call, and each lookup asks again as it starts.
    from knight import dispatch, osint

    owner, _ = owner_and_agent
    ran = []
    monkeypatch.setattr(osint, "execute", lambda c, scope, **kw: ran.append(c) or osint.Result("done", dict(c)))
    verified = {"engagement": "lab-001", "osint": {"subjects": {"domains": ["example.com"]}}}
    with pytest.raises(anchor.AnchorError, match=re.escape(f"no anchor at {anchor.anchor_path()}")):
        dispatch.execute_many([dict(LOOKUP)], verified, owner[1], workers=1)
    assert ran == []
    path = _pin(tmp_path, monkeypatch, owner[1])
    (result,) = dispatch.execute_many([dict(LOOKUP)], verified, owner[1], workers=1)
    assert ran == [LOOKUP] and result.status == "done"
    # An anchor removed once the run has started refuses the lookups after it, each one recorded as refused.
    read = anchor.require

    def then_gone(tool_class):
        found = read(tool_class)
        path.unlink(missing_ok=True)
        return found

    monkeypatch.setattr(anchor, "require", then_gone)
    (result,) = dispatch.execute_many([dict(LOOKUP)], verified, owner[1], workers=1)
    assert ran == [LOOKUP] and result.status == "refused" and result.failure_class == "infra_fatal"
    # Row X8: the dispatcher names an exception that escaped by its type alone, never its text.
    assert result.reasons == ["the call raised AnchorError out of its lane"]


@pytest.mark.parametrize("admin", [True, False])
def test_a_lookup_under_admin_mode_says_so_in_its_start(tmp_path, monkeypatch, owner_and_agent, enforced, admin):
    # Failed before the fix for admin mode on: dispatch read the anchor for each lookup and dropped what it
    # read, and osint.execute wrote its call_started with no anchor_admin, so a lookup knight run started under the
    # waiver did not say so in the chain. With admin mode off the entry keeps the shape it had.
    import base64

    import fakebackend
    from knight import dispatch, osint

    owner, _ = owner_and_agent
    verified = scope.verify(_owner_scope(tmp_path, owner), owner[1])
    found = anchor.Anchor(path=anchor.REAL_PATH, state=paths.home(), operator_keys=(anchor.fingerprint_file(owner[1]),), admin=admin)
    anchorfix.install(tmp_path, monkeypatch, anchor.render(found))
    body = (ROOT / "tests" / "fixtures" / "osint" / "crtsh_example.json").read_bytes()
    reply = {"question": "certificates for %.example.com", "method": "GET", "path": "/", "started": "2026-10-16T00:00:00.000000Z",
             "status": 200, "request_bytes": 120, "response_bytes": len(body), "body_b64": base64.b64encode(body).decode()}
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend())
    fake.answers = {"crtsh.names": lambda r: (json.dumps(reply) + "\n").encode()}
    # Only the anchor is under test: the gate says yes, and the name resolves to a public address with no lookup.
    monkeypatch.setattr(osint.gate, "ask", lambda c, s: osint.gate.Decision(True, []))
    monkeypatch.setattr(osint.authorize, "host_networks", lambda: [])
    real = osint.execute
    monkeypatch.setattr(osint, "execute", lambda c, s, **kw: real(c, s, resolver=lambda host: "2606:2800:220:1::1", sleep=lambda seconds: None, **kw))
    (result,) = dispatch.execute_many([dict(LOOKUP)], verified, owner[1], workers=1)
    assert result.status == "done", result.reasons
    (start,) = [e["data"] for e in audit.read("lab-001") if e["kind"] == audit.CALL_STARTED]
    assert start["lane"] == "osint"
    if admin:
        assert start["anchor_admin"] is True and start["anchor_sha256"] == anchor.load().sha256
    else:
        assert "anchor_admin" not in start and "anchor_sha256" not in start


def test_knight_run_calls_with_no_anchor_records_nothing(tmp_path, monkeypatch, owner_and_agent, enforced, capsys):
    # Failed before the fix: knight run --calls on a host with no anchor refused each call inside the pool,
    # where every refusal wrote a run record or a query and an infra_fatal entry in the chain. The run now asks the
    # anchor once before any call, so nothing is written, as for a single knight run --call.

    owner, _ = owner_and_agent
    lab = _owner_scope(tmp_path, owner)
    calls = tmp_path / "calls.json"
    calls.write_text(json.dumps([SCAN, LOOKUP]), encoding="utf-8")
    capsys.readouterr()
    assert cli.main(["run", "--scope", str(lab), "--pub", str(owner[1]), "--calls", str(calls)]) == 2
    assert f"no anchor at {anchor.anchor_path()}" in capsys.readouterr().err
    assert not audit.chain_path("lab-001").exists()
    assert not (paths.home() / "runs").exists()


def test_the_seam_is_off_only_in_the_tests():
    # A pin: the module says ENFORCE = True, and only tests/conftest.py turns it off; check_repo holds the source to it.
    import ast

    tree = ast.parse((ROOT / "src" / "knight" / "anchor.py").read_text(encoding="utf-8"))
    (value,) = [n.value for n in tree.body if isinstance(n, ast.Assign) and [getattr(t, "id", None) for t in n.targets] == ["ENFORCE"]]
    assert isinstance(value, ast.Constant) and value.value is True
    assert anchor.ENFORCE is False


def test_an_unsafe_anchor_refuses_the_run_even_with_the_seam_off(tmp_path, monkeypatch, owner_and_agent):
    # A pin, true before and after: an anchor anyone can write lets no call start, dry runs included, whatever the
    # seam says. The home's own check (step 3B/5) may refuse first; either way the reason is the anchor's.
    from knight import run

    owner, _ = owner_and_agent
    verified = scope.verify(_owner_scope(tmp_path, owner), owner[1])
    _pin(tmp_path, monkeypatch, owner[1]).chmod(0o666)
    for dry_run in (True, False):
        with pytest.raises((run.RunError, anchor.AnchorError), match="writable by its group or by everyone"):
            run.execute(dict(SCAN), verified, owner[1], dry_run=dry_run)


@pytest.mark.parametrize("tool_class", ["recon", "exploit"])
def test_require_refuses_an_unsafe_anchor_with_the_seam_off(tmp_path, monkeypatch, owner_and_agent, tool_class):
    # Require's own promise, apart from the home check that the run test above may meet first. With
    # ENFORCE off, as the other tests run, an anchor anyone can write still raises whatever the class.
    owner, _ = owner_and_agent
    assert anchor.ENFORCE is False
    _pin(tmp_path, monkeypatch, owner[1]).chmod(0o666)
    with pytest.raises(anchor.AnchorError, match="writable by its group or by everyone"):
        anchor.require(tool_class)


@pytest.mark.parametrize("admin", [False, True])
def test_a_call_under_admin_mode_says_so_in_its_commit(tmp_path, monkeypatch, owner_and_agent, enforced, admin):
    # Decision B10: admin mode lets the call through as any anchor does, and its call_started entry carries
    # anchor_admin, so every call that ran under the waiver is visible in the chain. With admin mode off the entry
    # keeps the shape it had, so the recorded parity chains do not move. Failed before 3B/7 for admin mode on: the
    # entry had no anchor_admin.
    import fakebackend
    from knight import run

    owner, _ = owner_and_agent
    verified = scope.verify(_owner_scope(tmp_path, owner), owner[1])
    found = anchor.Anchor(path=anchor.REAL_PATH, state=paths.home(), operator_keys=(anchor.fingerprint_file(owner[1]),), admin=admin)
    anchorfix.install(tmp_path, monkeypatch, anchor.render(found))
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers = {"nmap.service_scan": lambda r: b'<nmaprun><host><address addr="172.18.0.2" addrtype="ipv4"/></host></nmaprun>'}
    # Only the anchor is under test: the gate says yes.
    monkeypatch.setattr(run.gate, "ask", lambda c, s, **k: run.gate.Decision(True, []))
    result = run.execute(dict(SCAN), verified, owner[1])
    assert result.status == "done", result.reasons
    (start,) = [e["data"] for e in audit.read("lab-001") if e["kind"] == audit.CALL_STARTED]
    if admin:
        # The exact anchor the waiver came from: failed before the fix, which added anchor_sha256.
        assert start["anchor_admin"] is True and start["anchor_sha256"] == anchor.load().sha256
    else:
        assert "anchor_admin" not in start and "anchor_sha256" not in start


def test_a_call_is_held_to_the_admin_mode_its_anchor_read_found(tmp_path, monkeypatch, owner_and_agent, enforced):
    # Failed before the fix. The run read the anchor for its commit, and the approval check read it again: an
    # anchor turned to admin mode between the two let a key-file-only approval through under a waiver the commit did
    # not record. The call is now held to the one read, so it is refused as admin mode off requires.
    import fakebackend
    from knight import run

    owner, _ = owner_and_agent
    verified = scope.verify(_owner_scope(tmp_path, owner), owner[1])

    def body(admin):
        return anchor.render(anchor.Anchor(path=anchor.REAL_PATH, state=paths.home(), operator_keys=(anchor.fingerprint_file(owner[1]),), admin=admin))

    path = anchorfix.install(tmp_path, monkeypatch, body(False))
    dry = run.execute(dict(SCAN), verified, owner[1], dry_run=True).call
    call = dict(SCAN, args_sha256=dry["args_sha256"], exec_sha256=dry["exec_sha256"])
    signed = approval.sign(dict(call), "operator-1", owner[0])
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers = {"nmap.service_scan": lambda r: b'<nmaprun><host><address addr="172.18.0.2" addrtype="ipv4"/></host></nmaprun>'}
    monkeypatch.setattr(run.gate, "ask", lambda c, s, **k: run.gate.Decision(True, []))
    read = anchor.require

    def then_admin(tool_class):
        found = read(tool_class)
        path.write_text(body(True), encoding="utf-8")
        return found

    monkeypatch.setattr(anchor, "require", then_admin)
    result = run.execute(dict(call), verified, owner[1], approval_doc=signed)
    assert result.status == "refused" and "needs a passkey signature" in " ".join(result.reasons)
    assert not [e for e in audit.read("lab-001") if e["kind"] == audit.CALL_STARTED]


def _flip_after_require(monkeypatch, path, text):
    """Make anchor.require return its read and then rewrite the installed anchor to `text`, as root could mid-call."""
    read = anchor.require

    def then_flip(tool_class):
        found = read(tool_class)
        path.write_text(text, encoding="utf-8")
        return found

    monkeypatch.setattr(anchor, "require", then_flip)


def test_a_batch_call_is_held_to_the_admin_mode_its_anchor_read_found(tmp_path, monkeypatch, owner_and_agent, enforced):
    # The plan batch half of the test above. The run reads the anchor once and hands that read to
    # batch.expand, so an anchor turned to admin mode after the read does not let a key-file-only batch through.
    # Checked by mutation: with batch.expand reading the anchor again, the batch got past its passkey check.
    from knight import batch, run

    owner, _ = owner_and_agent
    verified = scope.verify(_owner_scope(tmp_path, owner), owner[1])

    def body(admin):
        return anchor.render(anchor.Anchor(path=anchor.REAL_PATH, state=paths.home(), operator_keys=(anchor.fingerprint_file(owner[1]),), admin=admin))

    path = anchorfix.install(tmp_path, monkeypatch, body(False))
    args = run.execute(dict(SCAN), verified, owner[1], dry_run=True).call["args_sha256"]
    plan_sha = "b" * 64
    doc = {
        "format": batch.FORMAT, "engagement": "lab-001", "run_id": "r1", "plan_sha256": plan_sha, "plan_entry": 1,
        "items": [{"rank": 1, "lane": SCAN["lane"], "tool": SCAN["tool"], "target": SCAN["target"], "args_sha256": args}],
        "signed_by": "operator-1", "expires": (approval._now() + timedelta(minutes=5)).strftime(approval.STAMP), "nonce": "n" * 22,
    }
    doc["signature"] = pairfix.pair_signed("batch", batch.canonical_bytes(doc), owner[0])
    monkeypatch.setattr(run.gate, "ask", lambda c, s, **k: run.gate.Decision(True, []))
    _flip_after_require(monkeypatch, path, body(True))
    result = run.execute(dict(SCAN, plan_sha256=plan_sha, rank=1), verified, owner[1], batch_doc=doc)
    assert result.status == "refused" and "needs a passkey signature" in " ".join(result.reasons), result.reasons
    assert not [e for e in audit.read("lab-001") if e["kind"] == audit.CALL_STARTED]


def test_a_call_keeps_the_admin_mode_its_anchor_read_found_when_it_is_turned_off(tmp_path, monkeypatch, owner_and_agent, enforced):
    # The reverse flip. Admin mode was on when the run read the anchor and is turned off after; the
    # call goes ahead under the read it was held to, and the chain names that read: its call_started carries
    # anchor_admin and the hash of the anchor text read, and the passkey settings recorded say admin mode was on.
    # Checked by mutation: with approval.verify or the policy record reading the anchor again, the call was refused
    # or the record said admin mode was off.
    import fakebackend
    from knight import run

    owner, _ = owner_and_agent
    verified = scope.verify(_owner_scope(tmp_path, owner), owner[1])

    def body(admin):
        return anchor.render(anchor.Anchor(path=anchor.REAL_PATH, state=paths.home(), operator_keys=(anchor.fingerprint_file(owner[1]),), admin=admin))

    first = body(True)
    path = anchorfix.install(tmp_path, monkeypatch, first)
    dry = run.execute(dict(SCAN), verified, owner[1], dry_run=True).call
    call = dict(SCAN, args_sha256=dry["args_sha256"], exec_sha256=dry["exec_sha256"])
    signed = approval.sign(dict(call), "operator-1", owner[0])
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    fake.answers = {"nmap.service_scan": lambda r: b'<nmaprun><host><address addr="172.18.0.2" addrtype="ipv4"/></host></nmaprun>'}
    monkeypatch.setattr(run.gate, "ask", lambda c, s, **k: run.gate.Decision(True, []))
    _flip_after_require(monkeypatch, path, body(False))
    result = run.execute(dict(call), verified, owner[1], approval_doc=signed)
    assert result.status == "done", result.reasons
    entries = audit.read("lab-001")
    (start,) = [e["data"] for e in entries if e["kind"] == audit.CALL_STARTED]
    assert start["anchor_admin"] is True and start["anchor_sha256"] == hashlib.sha256(first.encode("utf-8")).hexdigest()
    policy = [e["data"] for e in entries if e["kind"] in ("passkey_policy", "passkey_policy_changed")]
    assert policy and policy[-1]["settings"]["anchor_admin"] is True and policy[-1]["settings"]["anchor_sha256"] == start["anchor_sha256"]


def test_the_agent_rounds_repro_is_refused_end_to_end(tmp_path, monkeypatch, owner_and_agent, enforced, capsys):
    # The ES3 exit, through the command line. Before the anchor every step below ran; with it, the agent's own key
    # signs nothing, the scope it signed earlier no longer verifies, the owner's key in a fresh home and a ledger of
    # the agent's own are refused, and only the owner's own call in the pinned home goes ahead. Failed before 3B/7 at
    # its first step: with no anchor installed, knight run took the call.

    owner, agent = owner_and_agent
    mine = _owner_scope(tmp_path, owner)
    theirs = _lab(tmp_path, "theirs.yaml")
    assert cli.main(["scope", "sign", str(theirs), "--key", str(agent[0])]) == 0
    call = tmp_path / "scan.json"
    call.write_text(json.dumps(SCAN), encoding="utf-8")
    dry = ["run", "--scope", str(mine), "--pub", str(owner[1]), "--call", str(call), "--dry-run"]
    capsys.readouterr()

    # No anchor installed: knight run starts nothing, a dry run included.
    assert cli.main(dry) == 2
    assert f"no anchor at {anchor.anchor_path()}" in capsys.readouterr().err

    _pin(tmp_path, monkeypatch, owner[1])
    pinned_home = paths.home()
    # Each step names its own reason, so a step refused by some later check (no OPA on this host, say) fails here.
    own = tmp_path / "own.db"
    steps = {
        "the agent's key cannot sign": (["scope", "sign", str(_lab(tmp_path, "fresh.yaml")), "--key", str(agent[0])], [PINNED]),
        "its earlier scope does not verify": (["scope", "verify", str(theirs), "--pub", str(agent[1])], [PINNED]),
        "its dry run under the owner's scope is refused": (["run", "--scope", str(mine), "--pub", str(agent[1]), "--call", str(call), "--dry-run"], [PINNED]),
        "a ledger of its own is refused": (["run", "--scope", str(mine), "--pub", str(owner[1]), "--call", str(call), "--ledger", str(own)],
                                           ["is not the ledger the anchor pins", str(own)]),
    }
    for step, (argv, reasons) in steps.items():
        assert cli.main(argv) == 2, step
        err = capsys.readouterr().err
        assert "refuse:" in err, step
        for reason in reasons:
            assert reason in err, (step, err)
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "fresh-home"))
    assert cli.main(dry) == 2, "the owner's key in a fresh home"
    assert "is not the state folder the anchor pins" in capsys.readouterr().err

    monkeypatch.setenv("KNIGHT_HOME", str(pinned_home))
    assert cli.main(dry) == 0, capsys.readouterr().err
    assert '"args_sha256"' in capsys.readouterr().out


#
# macOS keeps access control lists (ACLs) apart from the mode bits, so a file of mode 0644 in a folder of mode 0755
# can still grant a user write. When /etc/knight existed before and the operator could write it, a process running
# as the operator could add an inheritable write entry to it, and the installed anchor carried that entry: the root
# check passed and the process could rewrite or remove the anchor. The read also checked the path and never the
# file it opened. Each test below failed before the fix, as its comment says.

_ACL_ENTRY = re.compile(r"^ \d+: ", re.M)


def _acl_lines(path):
    import subprocess

    shown = subprocess.run(["/bin/ls", "-led", str(path)], check=True, capture_output=True, text=True, timeout=60).stdout
    return _ACL_ENTRY.findall(shown)


def test_the_darwin_install_command_strips_access_control_lists_and_the_linux_one_needs_none():
    # Failed before: neither command removed an ACL from the folder or from the new file.
    text = anchor.render(_sound())
    script = anchor.install_command(text, group="wheel", platform="darwin").splitlines()[0]
    tested = script.index("[ -O /etc/knight ]")
    folder = script.index("/bin/chmod -N /etc/knight;")
    removed = script.index("/bin/rm -f /etc/knight/anchor.toml.new")
    assert tested < folder < removed
    mode = script.index("/bin/chmod 0644 /etc/knight/anchor.toml.new")
    new = script.index("/bin/chmod -N /etc/knight/anchor.toml.new")
    moved = script.index("/bin/mv -f /etc/knight/anchor.toml.new /etc/knight/anchor.toml")
    assert mode < new < moved
    linux = anchor.install_command(text, group="root", platform="linux")
    assert "-N" not in linux.replace(text, "")


@pytest.mark.skipif(sys.platform != "darwin", reason="access control lists apart from the mode bits are macOS's")
def test_the_install_command_leaves_no_access_control_list_from_a_folder_the_operator_could_write(tmp_path, monkeypatch):
    # The reproduction. Failed before: the installed anchor inherited the folder's write entry, ls -le showed it, the
    # mode was 0644 and load trusted it.
    import getpass
    import subprocess

    target = tmp_path / "etc-knight" / "anchor.toml"
    target.parent.mkdir(mode=0o755)
    entry = f"{getpass.getuser()} allow add_file,delete_child,file_inherit,write,append"
    subprocess.run(["/bin/chmod", "+a", entry, str(target.parent)], check=True, timeout=60)
    assert _acl_lines(target.parent)
    monkeypatch.setattr(anchor, "ROOT_UID", os.getuid())
    monkeypatch.setattr(anchor, "anchor_path", lambda: target)
    text = anchor.render(_sound(str(paths.home())))
    _run_unprivileged(text, target)
    assert target.read_bytes() == text.encode("utf-8")
    assert _acl_lines(target) == [] and _acl_lines(target.parent) == []
    assert anchor.load() is not None


@pytest.mark.parametrize(("field", "change", "why"), [
    ("st_ino", lambda v: v + 1, "is not the file the check found"),
    ("st_dev", lambda v: v + 1, "is not the file the check found"),
    ("st_uid", lambda v: v + 1, "is not owned by root"),
    ("st_mode", lambda v: v | 0o020, "is writable by its group or by everyone"),
    ("st_mode", lambda v: (v & ~0o170000) | 0o010000, "is not a regular file"),
])
def test_the_anchor_read_checks_the_file_it_opened(tmp_path, monkeypatch, field, change, why):
    # Failed before: load checked the path and never the file it opened, so a file swapped in after the check, or
    # changed on its way to the read, was read as the anchor.
    path = anchorfix.install(tmp_path, monkeypatch, anchorfix.text(paths.home()))
    real_fstat = os.fstat
    order = ("st_mode", "st_ino", "st_dev", "st_nlink", "st_uid", "st_gid", "st_size", "st_atime", "st_mtime", "st_ctime")

    def fstat(fd):
        values = list(real_fstat(fd)[:10])
        values[order.index(field)] = change(values[order.index(field)])
        return os.stat_result(values)

    monkeypatch.setattr(os, "fstat", fstat)
    with pytest.raises(anchor.AnchorError, match=re.escape(f"refusing the anchor: {path}") + ".*" + re.escape(why)):
        anchor.load()
    monkeypatch.setattr(os, "fstat", real_fstat)
    assert anchor.load() is not None


@pytest.mark.skipif(sys.platform != "darwin", reason="access control lists apart from the mode bits are macOS's")
@pytest.mark.parametrize("level", [0, 1, 2])
def test_an_anchor_or_folder_with_an_access_control_list_is_refused(tmp_path, monkeypatch, level):
    # Failed before: the root check read only the owner and the mode bits, so an entry granting this user write passed.
    import getpass
    import subprocess

    path = anchorfix.install(tmp_path, monkeypatch, anchorfix.text(paths.home()))
    held = (path, *path.parents)[level]
    subprocess.run(["/bin/chmod", "+a", f"{getpass.getuser()} allow write", str(held)], check=True, timeout=60)
    assert stat_mode(held.stat()) & 0o022 == 0
    shown = Path(os.path.realpath(held))
    why = anchor.root_owned_problem(path)
    assert why == f"{shown} carries an access control list, which can let an account other than root change it"
    with pytest.raises(anchor.AnchorError, match=re.escape(why)):
        anchor.load()
    subprocess.run(["/bin/chmod", "-N", str(held)], check=True, timeout=60)
    assert anchor.load() is not None


def test_a_python_the_tests_spawn_reads_no_anchor_either():
    """A child started with childenv.child_env sets the anchor seams the way conftest does, so it takes the test's
    KNIGHT_HOME on a machine with a root-owned anchor installed; without the shim it would refuse that home. It points
    the administrator's file into that home too, so it never reads this machine's /etc/knight/knight.toml."""
    home = os.environ["KNIGHT_HOME"]
    code = ("from knight import anchor, passkey, paths; "
            "print(anchor.anchor_path().exists(), anchor.STOP_AT, anchor.ENFORCE, paths.home(), passkey.admin_path())")
    child = subprocess.run([sys.executable, "-c", code], env=childenv.child_env(home), capture_output=True, text=True, timeout=60, check=False)
    assert child.returncode == 0, child.stderr
    assert child.stdout.split() == ["False", str(Path(home).parent), "True", home, str(Path(home) / "admin" / "knight.toml")]
