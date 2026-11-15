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


def _flags(words: list[str]) -> dict[str, list[str]]:
    """Each option of a docker run with the values it was given, up to the image (the first word that is no option)."""
    found: dict[str, list[str]] = {}
    alone = {"--rm", "--read-only", "-i"}
    i = 0
    while i < len(words) and words[i].startswith("-"):
        if words[i] in alone:
            found.setdefault(words[i], []).append("")
            i += 1
        else:
            found.setdefault(words[i], []).append(words[i + 1])
            i += 2
    return found


def test_the_broker_runs_with_the_tools_hardening_and_no_core_or_swap(monkeypatch):
    # Failed before its fix: knight.broker did not exist.
    import importlib
    from datetime import UTC, datetime

    from knight import container, daemons, guard, profile

    broker = importlib.import_module("knight.broker")
    monkeypatch.setattr(daemons, "docker", lambda: "/usr/bin/docker")
    daemon = daemons.Daemon("test", HOST)
    deadline = datetime(2033, 5, 18, 3, 33, 20, tzinfo=UTC)
    call = dict(call_id="c" * 32, attempt=1, deadline=deadline)
    spec = broker.Spec(
        source="censys", key_id="0123456789abcdef", host="api.example.test", address="192.0.2.10", method="GET",
        paths=("/v3/host/192.0.2.1",), header="Authorization", scheme="Bearer", accept="application/json",
        max_requests=1, max_reply=1 << 20, until=2_000_000_000,
    )
    cmd = broker.argv(spec, daemon=daemon, name="knight-0a1b2c3d4e5f", image="knight/broker:t", guard_name="knight-0a1b2c3d4e5f-guard",
                      run_id="run-1", engagement="agent-0123456789ab", lane="osint", **call)
    tool = container.container_argv(
        profile.Profile({"id": "fetch", "binary": "/opt/knight/fetch.py"}), ["fetch"], "container:knight-0a1b2c3d4e5f-guard",
        "knight-0a1b2c3d4e5f", "run-1", "agent-0123456789ab", "osint", "knight/osint:t", daemon=daemon, **call,
    )
    assert dockerargv.split(cmd)[0] == ["/usr/bin/docker", "--host", HOST] and dockerargv.sub(cmd) == "run"
    words, tool_words = dockerargv.args(cmd)[1:], dockerargv.args(tool)[1:]
    mine, theirs = _flags(words), _flags(tool_words)
    # Every hardening flag the tool runs with, the same way.
    for flag in ("--log-driver", "--cap-drop", "--security-opt", "--read-only", "--cpus", "--network"):
        assert mine[flag] == theirs[flag], flag
    # The broker is removed by Docker as it exits; the tool runs without --rm, so Knight can read Docker's
    # record of a memory kill in it before Knight removes it.
    assert mine["--rm"] == [""] and "--rm" not in theirs
    assert mine["--tmpfs"] == ["/tmp:rw,noexec,nosuid,size=1m"]
    # Its own user, small limits, no core dump, and no swap beyond its memory.
    assert mine["--user"] == ["65533:65533"] and theirs["--user"] == ["65534:65534"]
    assert mine["--memory"] == mine["--memory-swap"] == ["64m"]
    assert mine["--pids-limit"] == ["16"] and mine["--ulimit"] == ["core=0"]
    # Standard input open, for the key's frame and as the call's live channel.
    assert mine["-i"] == [""]
    assert mine["--name"] == ["knight-0a1b2c3d4e5f-broker"]
    labels = mine["--label"]
    assert labels[:4] == ["knight.run=run-1", "knight.engagement=agent-0123456789ab", "knight.role=broker", "knight.lane=osint"]
    assert [w for pair in zip(["--label"] * len(labels[4:]), labels[4:], strict=True) for w in pair] == guard.call_labels(*call.values())
    # Nothing that could carry a key or widen the container: no environment, mount, capability or entrypoint.
    for flag in ("-e", "--env", "--env-file", "-v", "--volume", "--mount", "--cap-add", "--privileged", "--entrypoint", "--device", "-d"):
        assert flag not in mine, flag
    image_at = len(words) - len(broker.broker_args(spec)) - 1
    assert words[image_at] == "knight/broker:t" and words[image_at + 1 :] == broker.broker_args(spec)
