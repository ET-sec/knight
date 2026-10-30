"""The root-owned anchor, its read side (step 3B/2) and `knight anchor init` (step 3B/3): /etc/knight/anchor.toml is read only when root owns it and every folder above it, and only when Knight understands every line.

Each test in the first sections failed before step 3B/2, when the module `knight.anchor` did not exist; the init tests at the end failed before step 3B/3.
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


# --- knight anchor init: the text, the install command and B10's admin flag (step 3B/3) ------------------------
#
# Every test below failed before step 3B/3: anchor.render, anchor.install_command and the init command did not exist.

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


def test_a_name_with_quotes_and_control_characters_is_written_as_toml_reads_it():
    odd = anchor.Approver(**{**LAPTOP.__dict__, "name": 'my "laptop"\\\n\x7fé\U0001f511'})
    want = _sound(state='/srv/a "quoted" state', approvers=(odd,))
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
    for program in ("install", "tee", "chown", "chmod", "mv"):
        assert re.search(rf"(^|[ ;'])/[a-z/]+/{program} ", script), program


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


def test_the_install_command_installs_the_text_it_shows(tmp_path, monkeypatch):
    # The command run as printed, but with this user and group in root's place and the test's own folder in place of
    # /etc/knight, and with the two sudo words taken out: no test calls sudo or writes under /etc.
    import grp
    import pwd
    import subprocess

    owner, group = pwd.getpwuid(os.getuid()).pw_name, grp.getgrgid(os.getgid()).gr_name
    target = tmp_path / "etc-knight" / "anchor.toml"
    monkeypatch.setattr(anchor, "ROOT_UID", os.getuid())
    monkeypatch.setattr(anchor, "anchor_path", lambda: target)
    for admin in (True, False):  # install admin mode, then relax it with a second install
        text = anchor.render(_sound(str(paths.home()), admin=admin, approvers=(LAPTOP,)))
        command = anchor.install_command(text, group=group, owner=owner, path=target)
        unprivileged = command.replace("/usr/bin/sudo -k\n", ":\n").replace("/usr/bin/sudo ", "", 1)
        assert "sudo" not in unprivileged.replace(text, "")
        subprocess.run(["/bin/sh", "-c", unprivileged], check=True, timeout=60)
        assert target.read_bytes() == text.encode("utf-8")
        st = target.stat()
        assert stat_mode(st) == 0o644 and st.st_uid == os.getuid() and st.st_gid == os.getgid()
        assert stat_mode(target.parent.stat()) == 0o755
        assert not (target.parent / "anchor.toml.new").exists()
        got = anchor.load()
        assert got is not None and got.admin is admin


def stat_mode(st):
    import stat as stat_module

    return stat_module.S_IMODE(st.st_mode)


# --- the init command -----------------------------------------------------------------------------------------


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


def test_anchor_init_never_loads_the_private_key(tmp_path, capsys, monkeypatch, terminal):
    pub = _keys(tmp_path)
    monkeypatch.setattr(scope, "_private_key", lambda path: pytest.fail(f"anchor init loaded a private key, {path}"))
    assert cli.main(["anchor", "init", "--pub", str(pub)]) == 0
    capsys.readouterr()
    # A private key named as --pub is refused as not a public key; it is never parsed as a private one.
    assert cli.main(["anchor", "init", "--pub", str(tmp_path / "op.key")]) == 2
    assert "not an ed25519 public key" in capsys.readouterr().err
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
