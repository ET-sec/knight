"""Tests read a docker command line past its global options, the way docker itself does (tests/dockerargv.py)."""

import pytest

import dockerargv

HOST = "unix:///knight-test/docker.sock"


@pytest.mark.parametrize("flags", [[], ["--host", HOST], [f"--host={HOST}"], ["-H", HOST], ["--context", "desktop-linux"], ["--debug", "--host", HOST]])
def test_the_subcommand_and_its_arguments_are_found_with_or_without_a_daemon_flag(flags):
    # Slice 3.2 puts the daemon's name before every subcommand, which moves the subcommand from cmd[1] to cmd[3].
    cmd = ["/usr/bin/docker", *flags, "kill", "knight-000000000003"]
    assert dockerargv.split(cmd) == (["/usr/bin/docker", *flags], "kill", ["knight-000000000003"])
    assert dockerargv.sub(cmd) == "kill"
    assert dockerargv.args(cmd) == ["kill", "knight-000000000003"]


def test_flags_after_the_subcommand_belong_to_it():
    # `docker run --rm --name x` is run's own options; only what precedes the subcommand is docker's.
    assert dockerargv.split(["docker", "--host", HOST, "run", "--rm", "--name", "x"]) == (["docker", "--host", HOST], "run", ["--rm", "--name", "x"])


@pytest.mark.parametrize("cmd", [["docker", "--hots", HOST, "ps"], ["docker", "--rm", "run"]])
def test_an_option_docker_does_not_have_is_never_read_as_the_subcommand(cmd):
    # A misspelled flag would otherwise make its value, a socket path, read as the subcommand.
    with pytest.raises(ValueError, match="is not a docker global option"):
        dockerargv.split(cmd)


@pytest.mark.parametrize("cmd", [["docker"], ["docker", "--host", HOST]])
def test_a_command_line_with_no_subcommand_is_refused(cmd):
    # A test asking for the subcommand of a command that has none is reading the wrong command.
    with pytest.raises(ValueError, match="names no docker subcommand"):
        dockerargv.split(cmd)
