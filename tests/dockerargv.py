"""Reads a docker command line the way the docker command line itself does, past any global options.

Slice 3.2 puts the daemon's name before the subcommand of every docker
command Knight runs (`docker --host <socket> run ...`), so a test that reads
`cmd[1]` as the subcommand, or compares a whole argv with a literal, would
break or, worse, match the wrong word. Tests read the subcommand and its
arguments through `split` instead, which holds with or without the flag.
"""

from __future__ import annotations

from collections.abc import Sequence

# docker's global options that take a value, and the ones that stand alone (`docker --help`).
VALUED = frozenset({"--host", "-H", "--context", "-c", "--config", "--log-level", "-l", "--tlscacert", "--tlscert", "--tlskey"})
ALONE = frozenset({"--debug", "-D", "--tls", "--tlsverify"})


def split(cmd: Sequence[str]) -> tuple[list[str], str, list[str]]:
    """The binary with its global options, the subcommand, and every argument after the subcommand.

    An option docker does not know is refused, so a test never reads a misspelled flag as the subcommand.
    """
    i = 1
    while i < len(cmd) and str(cmd[i]).startswith("-"):
        flag, joined, _ = str(cmd[i]).partition("=")
        if flag in VALUED:
            i += 1 if joined else 2
        elif flag in ALONE:
            i += 1
        else:
            raise ValueError(f"{cmd[i]!r} is not a docker global option in {list(cmd)!r}")
    if i >= len(cmd):
        raise ValueError(f"{list(cmd)!r} names no docker subcommand")
    return list(cmd[:i]), cmd[i], list(cmd[i + 1:])


def sub(cmd: Sequence[str]) -> str:
    """The docker subcommand: `run`, `kill`, `ps`, `network`, `image` and so on."""
    return split(cmd)[1]


def args(cmd: Sequence[str]) -> list[str]:
    """The subcommand and everything after it, the part of a docker argv the daemon's name never changes."""
    _, name, rest = split(cmd)
    return [name, *rest]
