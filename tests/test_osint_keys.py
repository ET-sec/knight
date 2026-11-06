"""`knight osint key add`, `list` and `remove`: one sealed application programming interface (API) key per source and
engagement.

A key comes from a terminal with echo off (getpass) or from a file descriptor, never from the command line or the
environment. The audit chain names the key id alone. Each test here failed before this commit: there was no
`knight osint key` command and no `osint.add_key`, `osint.remove_key` or `osint.stored_keys`.

No profile names a broker map yet, so every source is refused a key (`test_a_key_for_a_source_with_no_broker_is_refused`
pins that); the other tests stand a broker map in for crtsh through `osint.broker_map`.
"""

from __future__ import annotations

import contextlib
import getpass
import io
import os
import sys
import warnings
from pathlib import Path

import pytest

import sealed
from knight import audit, cli, close, osint, records, scope

pytestmark = pytest.mark.usefixtures("threads_end_with_their_test")

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "scope" / "lab.yaml"
ENGAGEMENT = "lab-001"
SOURCE = "crtsh"
CANARY = b"KNIGHTOSINTKEYCANARY5d1f0b37c2"
SECOND = b"KNIGHTOSINTKEYSECOND80a4c9e1d6"
# A broker map as a profile would name one; only its presence matters to the key commands.
BROKER = {"host": "crt.sh", "method": "GET", "paths": ["/{subject}"]}


@pytest.fixture
def signed(tmp_path):
    """The example scope signed with a throwaway key: its path, its public key and the verified scope."""
    path = tmp_path / "lab.yaml"
    path.write_text(EXAMPLE.read_text())
    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    return path, public, scope.verify(path, public), private


@pytest.fixture
def brokered(monkeypatch):
    """crtsh stands in for a source whose profile names a broker map."""
    monkeypatch.setattr(
        osint, "broker_map", lambda tool: dict(BROKER) if tool == SOURCE else None
    )


class _Stdin(io.StringIO):
    """A standard input that says whether it is a terminal and fails the test when anything reads it."""

    def __init__(self, tty: bool) -> None:
        super().__init__("")
        self.tty = tty

    def isatty(self) -> bool:
        return self.tty

    def read(self, *_args, **_kwargs):
        raise AssertionError("standard input was read")

    def readline(self, *_args, **_kwargs):
        raise AssertionError("standard input was read")


def _never_getpass(*_args, **_kwargs):
    raise AssertionError("getpass was reached")


def descriptor(data: bytes) -> int:
    """The read end of a pipe holding `data`, as a script hands a key to --key-fd."""
    read, write = os.pipe()
    os.write(write, data)
    os.close(write)
    return read


def add_argv(signed, *more: str) -> list[str]:
    path, public, _, _ = signed
    return [
        "osint",
        "key",
        "add",
        "--scope",
        str(path),
        "--pub",
        str(public),
        "--source",
        SOURCE,
        *more,
    ]


def remove_argv(signed, source: str = SOURCE) -> list[str]:
    path, public, _, _ = signed
    return [
        "osint",
        "key",
        "remove",
        "--scope",
        str(path),
        "--pub",
        str(public),
        "--source",
        source,
    ]


def key_entries(engagement: str = ENGAGEMENT) -> list[dict]:
    if not audit.chain_path(engagement).exists():
        return []
    return [
        e["data"] for e in audit.read(engagement) if e["kind"] == osint.TOOL_KEY_ENTRY
    ]


def key_file(engagement: str = ENGAGEMENT, source: str = SOURCE) -> Path:
    return records.toolkeys_dir(engagement) / f"{source}.key"


def files_under(folder: Path) -> list[Path]:
    return (
        sorted(p for p in folder.rglob("*") if p.is_file()) if folder.exists() else []
    )


def assert_nowhere(key: bytes, *texts: str) -> None:
    """The key is in no text given and in no file under the Knight home, in plaintext."""
    for text in texts:
        assert key.decode() not in text
    for path in files_under(records.home()):
        assert key not in path.read_bytes(), path


def test_key_add_reads_from_the_descriptor_and_the_chain_holds_only_the_key_id(
    signed, brokered, monkeypatch, capsys
):
    monkeypatch.setattr(sys, "stdin", _Stdin(tty=False))
    monkeypatch.setattr(getpass, "getpass", _never_getpass)
    fd = descriptor(CANARY + b"\n")
    assert cli.main(add_argv(signed, "--key-fd", str(fd))) == 0
    out, err = capsys.readouterr()
    # The command read the descriptor and closed it.
    with pytest.raises(OSError):
        os.fstat(fd)
    (entry,) = key_entries()
    key_id = entry["key_id"]
    assert entry == {
        "op": "added",
        "source": SOURCE,
        "key_id": key_id,
        "replaced": None,
    }
    assert records.KEY_ID.fullmatch(key_id)
    assert out.strip() == f"stored key {key_id} for {SOURCE} in {ENGAGEMENT}"
    assert osint.stored_keys(ENGAGEMENT) == {SOURCE: key_id}
    # The canary is found where it must be, so its absence below is no accident: the sealed file opens to it, one
    # trailing line feed taken off, under the id the chain names.
    assert records.open_tool_key(ENGAGEMENT, SOURCE) == (key_id, bytearray(CANARY))
    assert key_file().exists()
    assert_nowhere(CANARY, audit.chain_path(ENGAGEMENT).read_text(), out, err)


def test_key_add_on_a_terminal_reads_without_echo(
    signed, brokered, monkeypatch, capsys
):
    asked = []

    def typed(prompt="Password: ", stream=None):
        asked.append(prompt)
        return CANARY.decode()

    monkeypatch.setattr(sys, "stdin", _Stdin(tty=True))
    monkeypatch.setattr(getpass, "getpass", typed)
    assert cli.main(add_argv(signed)) == 0
    out, err = capsys.readouterr()
    assert asked == [f"API key for {SOURCE} (not shown): "]
    (entry,) = key_entries()
    assert records.open_tool_key(ENGAGEMENT, SOURCE) == (
        entry["key_id"],
        bytearray(CANARY),
    )
    assert_nowhere(CANARY, audit.chain_path(ENGAGEMENT).read_text(), out, err)

    # A terminal getpass cannot turn echo off on would show the key as it is typed: refused, nothing stored.
    def echoing(prompt="Password: ", stream=None):
        warnings.warn(
            "Can not control echo on the terminal.",
            getpass.GetPassWarning,
            stacklevel=2,
        )
        return SECOND.decode()

    monkeypatch.setattr(getpass, "getpass", echoing)
    assert cli.main(add_argv(signed)) == 2
    out, err = capsys.readouterr()
    assert "cannot turn echo off" in err and SECOND.decode() not in out + err
    assert len(key_entries()) == 1
    assert records.open_tool_key(ENGAGEMENT, SOURCE)[1] == bytearray(CANARY)


def test_key_add_with_no_terminal_and_no_descriptor_is_refused_and_stores_nothing(
    signed, brokered, monkeypatch, capsys
):
    monkeypatch.setattr(sys, "stdin", _Stdin(tty=False))
    monkeypatch.setattr(getpass, "getpass", _never_getpass)
    with warnings.catch_warnings(record=True) as seen:
        warnings.simplefilter("always")
        assert cli.main(add_argv(signed)) == 2
    assert not [w for w in seen if issubclass(w.category, getpass.GetPassWarning)]
    err = capsys.readouterr().err
    assert "a key never comes from the command line or the environment" in err
    assert "run this on a terminal, or give it on --key-fd N" in err
    assert key_entries() == [] and not key_file().exists()


def test_key_add_has_no_option_that_takes_the_key(
    signed, brokered, monkeypatch, capsys
):
    parser = cli.build_parser()
    commands = next(a for a in parser._actions if a.dest == "command").choices
    osint_cmds = next(
        a for a in commands["osint"]._actions if a.dest == "osint_cmd"
    ).choices
    key_cmds = next(
        a for a in osint_cmds["key"]._actions if a.dest == "key_cmd"
    ).choices
    assert set(key_cmds) == {"add", "list", "remove"}
    options = {
        option
        for action in key_cmds["add"]._actions
        for option in action.option_strings
    }
    assert options == {"-h", "--help", "--scope", "--pub", "--source", "--key-fd"}
    monkeypatch.setattr(sys, "stdin", _Stdin(tty=False))
    monkeypatch.setattr(getpass, "getpass", _never_getpass)
    for words in (
        ["--key", CANARY.decode()],
        [f"--key={CANARY.decode()}"],
        ["--api-key", CANARY.decode()],
        ["--token", CANARY.decode()],
    ):
        with pytest.raises(SystemExit) as exc:
            cli.main(add_argv(signed, *words))
        assert exc.value.code == 2
        # --key is no abbreviation of --key-fd: it is refused as unknown and never read as a descriptor number.
        err = capsys.readouterr().err
        assert UNKNOWN_WORDS in err and "--key-fd: invalid" not in err
    # A key in the environment is never read: with no terminal and no descriptor the command is refused.
    for name in (
        "KNIGHT_API_KEY",
        "KNIGHT_TOOL_KEY",
        "CENSYS_API_KEY",
        "CRTSH_API_KEY",
        "API_KEY",
    ):
        monkeypatch.setenv(name, CANARY.decode())
    assert cli.main(add_argv(signed)) == 2
    assert key_entries() == [] and not key_file().exists()


# What a command under knight osint says of words it does not take, which it never repeats (cli._OsintParser).
UNKNOWN_WORDS = "does not take one or more of the words given"


def test_a_key_given_as_a_word_a_key_command_does_not_take_is_never_repeated(
    signed, brokered, monkeypatch, capsys
):
    # Argparse's own refusal of unknown words repeats them, so
    # `knight osint key add --key VALUE` printed the key on standard error, where a terminal log or a CI log keeps it.
    # Failed before its change: the refusal named the canary.
    path, public, _, _ = signed
    monkeypatch.setattr(sys, "stdin", _Stdin(tty=False))
    monkeypatch.setattr(getpass, "getpass", _never_getpass)
    for argv in (
        add_argv(signed, "--key", CANARY.decode()),
        add_argv(signed, f"--key={CANARY.decode()}"),
        add_argv(signed, CANARY.decode()),
        ["osint", "key", "list", ENGAGEMENT, CANARY.decode()],
        [
            "osint",
            "key",
            "remove",
            "--scope",
            str(path),
            "--pub",
            str(public),
            "--source",
            "censys",
            "--key",
            CANARY.decode(),
        ],
    ):
        with pytest.raises(SystemExit) as exc:
            cli.main(argv)
        assert exc.value.code == 2
        captured = capsys.readouterr()
        assert UNKNOWN_WORDS in captured.err, captured.err
        assert CANARY.decode() not in captured.err + captured.out
    assert key_entries() == [] and not key_file().exists()


def test_no_parser_under_knight_osint_repeats_a_word_the_operator_typed(
    monkeypatch, capsys
):
    # Only the parsers of the key commands refused without repeating,
    # so a key typed before `add` or in place of a command name came back in argparse's "invalid choice" refusal,
    # from the parser of `knight osint key` or of `knight osint`. Failed before its change: stderr held the canary.
    canary = CANARY.decode()
    leaked = []
    monkeypatch.setattr(sys, "stdin", _Stdin(tty=False))
    monkeypatch.setattr(getpass, "getpass", _never_getpass)
    for argv in (
        ["osint", "key", "--key", canary, "add"],
        ["osint", "key", canary],
        ["osint", "--key", canary, "key", "list"],
        ["osint", canary],
        # An ambiguous option, a value of the wrong type and a value given to an option that takes none: argparse
        # quotes each one back.
        ["osint", "run", f"--s={canary}"],
        ["osint", "list", ENGAGEMENT, "--passphrase-fd", canary],
        ["osint", "queries", ENGAGEMENT, f"--json={canary}"],
    ):
        with pytest.raises(SystemExit) as exc:
            cli.main(argv)
        captured = capsys.readouterr()
        said = captured.err + captured.out
        if exc.value.code != 2 or canary in said or UNKNOWN_WORDS not in captured.err:
            leaked.append((argv[1:], exc.value.code, said))
    assert leaked == []
    # A missing argument names only the command's own arguments, so its text stays argparse's.
    with pytest.raises(SystemExit) as exc:
        cli.main(["osint", "key", "list"])
    assert exc.value.code == 2
    assert "the following arguments are required: engagement" in capsys.readouterr().err
    # A command outside knight osint keeps argparse's own refusal.
    with pytest.raises(SystemExit) as exc:
        cli.main(["scope", canary])
    assert (
        exc.value.code == 2 and f"invalid choice: '{canary}'" in capsys.readouterr().err
    )


def _documented_osint_commands() -> list[list[str]]:
    """Each `knight osint` command line in docs/tools/osint.md's code blocks, with its placeholders filled."""
    page = (ROOT / "docs" / "tools" / "osint.md").read_text()
    found, fenced = [], False
    for line in page.splitlines():
        if line.startswith("```"):
            fenced = not fenced
            continue
        # A line that pipes a secrets tool into the command: the command is what follows the pipe.
        command = line.split("| ", 1)[-1].strip()
        if fenced and command.startswith("knight osint "):
            found.append(command.replace("<engagement>", ENGAGEMENT).split()[1:])
    return found


def test_every_knight_osint_command_the_tools_page_shows_still_parses(monkeypatch):
    # The refusal that repeats no word covers every parser under knight osint: each command line the page shows still
    # reaches its own command, run here through cli.main with the commands themselves stubbed.
    reached = []
    names = (
        "_osint_run",
        "_osint_list",
        "_osint_queries",
        "_osint_key_add",
        "_osint_key_list",
        "_osint_key_remove",
    )
    for name in names:
        monkeypatch.setattr(
            cli, name, lambda args, name=name: reached.append(name) or 0
        )
    commands = _documented_osint_commands()
    assert len(commands) >= 8, commands
    for argv in commands:
        assert cli.main(argv) == 0, argv
    assert set(reached) == set(names), reached


def test_a_key_for_a_source_with_no_broker_is_refused(signed, monkeypatch, capsys):
    _, _, verified, _ = signed
    sealed.key(ENGAGEMENT, verified)
    # No profile names a broker map yet, so every osint source is refused a key; a tool of another lane too.
    for source in ("crtsh", "rdap", "mail_posture", "nmap"):
        with pytest.raises(osint.OsintError) as refused:
            osint.add_key(ENGAGEMENT, source, bytearray(CANARY), verified)
        assert repr(source) in str(refused.value) and CANARY.decode() not in str(
            refused.value
        )
    # The command refuses it before it asks for the key, so the operator types nothing for a source that takes none.
    monkeypatch.setattr(sys, "stdin", _Stdin(tty=True))
    monkeypatch.setattr(getpass, "getpass", _never_getpass)
    assert cli.main(add_argv(signed)) == 2
    assert "names no broker" in capsys.readouterr().err
    assert key_entries() == [] and not records.toolkeys_dir(ENGAGEMENT).exists()


def test_key_add_replaces_and_names_the_replaced_key_id(signed, brokered, capsys):
    _, _, verified, _ = signed
    first = osint.add_key(ENGAGEMENT, SOURCE, bytearray(CANARY), verified)
    assert cli.main(add_argv(signed, "--key-fd", str(descriptor(SECOND)))) == 0
    out = capsys.readouterr().out
    added = key_entries()
    assert [e["op"] for e in added] == ["added", "added"]
    second = added[1]["key_id"]
    assert added[0] == {
        "op": "added",
        "source": SOURCE,
        "key_id": first,
        "replaced": None,
    }
    assert added[1] == {
        "op": "added",
        "source": SOURCE,
        "key_id": second,
        "replaced": first,
    }
    assert second != first and f"stored key {second} for {SOURCE}" in out
    assert records.open_tool_key(ENGAGEMENT, SOURCE) == (second, bytearray(SECOND))
    assert [p.name for p in records.toolkeys_dir(ENGAGEMENT).iterdir()] == [
        f"{SOURCE}.key"
    ]
    assert osint.stored_keys(ENGAGEMENT) == {SOURCE: second}
    # list reads the chain and opens nothing.
    assert cli.main(["osint", "key", "list", ENGAGEMENT]) == 0
    out, err = capsys.readouterr()
    assert out.split() == [SOURCE, second]
    assert_nowhere(CANARY, out, err)
    assert_nowhere(SECOND, out, err, audit.chain_path(ENGAGEMENT).read_text())


# --- a re-added identical key ------------------------
# Each test below failed before its fix: adding the live key again wrote a second `added` entry, which restarted the
# key's age clock and opened a fresh request budget for the same token.


def test_key_add_of_the_live_key_again_is_refused_and_writes_nothing(
    signed, brokered, monkeypatch, capsys
):
    _, _, verified, _ = signed
    first = osint.add_key(ENGAGEMENT, SOURCE, bytearray(CANARY), verified)
    chain, stored = (
        audit.chain_path(ENGAGEMENT).read_bytes(),
        key_file().read_bytes(),
    )
    with pytest.raises(osint.OsintError) as refused:
        osint.add_key(ENGAGEMENT, SOURCE, bytearray(CANARY), verified)
    message = str(refused.value)
    assert repr(ENGAGEMENT) in message and repr(SOURCE) in message
    assert first in message and "already" in message
    monkeypatch.setattr(sys, "stdin", _Stdin(tty=False))
    assert cli.main(add_argv(signed, "--key-fd", str(descriptor(CANARY)))) == 2
    out, err = capsys.readouterr()
    assert first in err and out == ""
    assert audit.chain_path(ENGAGEMENT).read_bytes() == chain
    assert key_file().read_bytes() == stored
    assert [e["key_id"] for e in key_entries()] == [first]
    assert_nowhere(CANARY, message, out, err)
    # A different token is a new key, and is taken as a replacement.
    second = osint.add_key(ENGAGEMENT, SOURCE, bytearray(SECOND), verified)
    assert second != first and osint.stored_keys(ENGAGEMENT) == {SOURCE: second}


def test_key_add_compares_the_live_key_in_constant_time_and_zeroes_its_copy(
    signed, brokered, monkeypatch
):
    _, _, verified, _ = signed
    osint.add_key(ENGAGEMENT, SOURCE, bytearray(CANARY), verified)
    opened, compared = [], []
    real_open, real_compare = records.open_tool_key, osint.hmac.compare_digest

    def open_tool_key(engagement, source):
        key_id, key = real_open(engagement, source)
        opened.append(key)
        return key_id, key

    def compare_digest(a, b):
        compared.append((bytes(a), bytes(b)))
        return real_compare(a, b)

    monkeypatch.setattr(records, "open_tool_key", open_tool_key)
    monkeypatch.setattr(osint.hmac, "compare_digest", compare_digest)
    for given in (CANARY, SECOND):
        with contextlib.suppress(osint.OsintError):
            osint.add_key(ENGAGEMENT, SOURCE, bytearray(given), verified)
    # Each add opened the live key once, compared it with the given one through compare_digest, and left the opened
    # copy all zeroes, the refused add and the taken one alike.
    assert compared == [(CANARY, CANARY), (CANARY, SECOND)]
    assert [len(k) for k in opened] == [len(CANARY), len(CANARY)]
    assert all(k == bytearray(len(k)) for k in opened)


def test_key_remove_leaves_no_file_and_one_removed_entry(signed, brokered, capsys):
    _, _, verified, _ = signed
    key_id = osint.add_key(ENGAGEMENT, SOURCE, bytearray(CANARY), verified)
    assert cli.main(remove_argv(signed)) == 0
    out = capsys.readouterr().out
    assert key_id in out and CANARY.decode() not in out
    assert not key_file().exists()
    removed = [e for e in key_entries() if e["op"] == "removed"]
    assert removed == [{"op": "removed", "source": SOURCE, "key_id": key_id}]
    assert osint.stored_keys(ENGAGEMENT) == {}
    assert cli.main(["osint", "key", "list", ENGAGEMENT]) == 0
    assert SOURCE not in capsys.readouterr().out
    # Removing again finds no key: refused, and the chain gains nothing.
    assert cli.main(remove_argv(signed)) == 2
    assert "has no API key stored" in capsys.readouterr().err
    assert len(key_entries()) == 2


def test_key_add_for_a_closed_engagement_is_refused(
    signed, brokered, idle_daemons, capsys
):
    path, public, verified, private = signed
    sealed.key(ENGAGEMENT, verified)
    audit.halt(ENGAGEMENT, "the test is over", "operator")
    close.close(
        ENGAGEMENT, verified["operator"], private, public, verified_scope=verified
    )
    with pytest.raises(
        (osint.OsintError, records.RecordError, audit.AuditError)
    ) as refused:
        osint.add_key(ENGAGEMENT, SOURCE, bytearray(CANARY), verified)
    assert CANARY.decode() not in str(refused.value)
    assert cli.main(add_argv(signed, "--key-fd", str(descriptor(CANARY)))) == 2
    assert CANARY.decode() not in capsys.readouterr().err
    assert key_entries() == [] and not key_file().exists()


def test_key_add_under_another_engagements_scope_is_refused(signed, brokered):
    _, _, verified, _ = signed
    sealed.key(ENGAGEMENT, verified)
    with pytest.raises(osint.OsintError) as refused:
        osint.add_key("lab-other", SOURCE, bytearray(CANARY), verified)
    assert "lab-other" in str(refused.value) and CANARY.decode() not in str(
        refused.value
    )
    assert key_entries("lab-other") == [] and not key_file("lab-other").exists()
    assert key_entries() == [] and not key_file().exists()


@pytest.mark.parametrize(
    ("data", "said"),
    [
        (b"K" * 4096 + b"\nK", "longer than 4096 bytes"),
        (b"K" * 4097, "longer than 4096 bytes"),
        (CANARY + b"\r\n", "outside printable ASCII"),
        (b"", "is empty"),
        # The five characters a JSON encoder writes escaped, the two more an HTML
        # encoder writes escaped and the scrub marker's brackets.
        *(
            (
                CANARY[:8] + c + CANARY[8:],
                "a quote, apostrophe, plus sign, backslash, angle bracket, square bracket or ampersand",
            )
            for c in (b'"', b"\\", b"<", b">", b"&", b"'", b"+", b"[", b"]")
        ),
    ],
    ids=[
        "past-a-line-feed",
        "one-over",
        "carriage-return",
        "empty",
        "quote",
        "backslash",
        "less-than",
        "greater-than",
        "ampersand",
        "apostrophe",
        "plus",
        "left-bracket",
        "right-bracket",
    ],
)
def test_a_descriptor_key_the_store_refuses_is_refused_and_never_repeated(
    signed, brokered, monkeypatch, capsys, data, said
):
    # The descriptor is read one byte past the largest key and its line feed, so a key longer than the cap is refused
    # and never cut down to one that fits.
    monkeypatch.setattr(sys, "stdin", _Stdin(tty=False))
    assert cli.main(add_argv(signed, "--key-fd", str(descriptor(data)))) == 2
    err = capsys.readouterr().err
    assert said in err and CANARY[8:].decode() not in err and "KKKK" not in err
    assert key_entries() == [] and not key_file().exists()


def test_a_descriptor_that_cannot_be_read_is_refused(
    signed, brokered, monkeypatch, capsys
):
    monkeypatch.setattr(sys, "stdin", _Stdin(tty=False))
    read, write = os.pipe()
    os.close(read)
    try:
        assert cli.main(add_argv(signed, "--key-fd", str(write))) == 2
    finally:
        with pytest.raises(OSError):
            os.close(write)
    assert (
        f"cannot read the key from file descriptor {write}" in capsys.readouterr().err
    )
    assert key_entries() == [] and not key_file().exists()
