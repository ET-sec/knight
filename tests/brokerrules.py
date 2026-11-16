"""The shape of the guard's `OUTPUT` rules to a brokered call's destination, read from `iptables -S OUTPUT`.

The guard opens the destination on port 443 to the broker's user alone. B2's counting pair and
reopen rule (6f6b4d67) add three rules to the destination that give no verdict: one with no target that matches a
connection not yet marked, one that sets its mark, and one with no target that matches a SYN on an established
connection. A packet falls through those three, so the one `ACCEPT` to the destination is still the broker's.

`destination_problems` lists what is wrong with a listing, empty when it holds the shape:

1. exactly one rule to the destination ends in `-j ACCEPT`, and it is the last of them;
2. exactly three others: two with no `-j` at all, and one whose target is exactly `CONNMARK --set-xmark 0x1/0x1`;
3. every one of the four holds `--dport 443` and `-m owner --uid-owner <the broker's uid>`, so no counting rule counts
   the tool's dropped packets as connections let out;
4. in the whole `OUTPUT` chain the only other `ACCEPT` is loopback's, `-A OUTPUT -o lo -j ACCEPT`.

What those points let by is refused too: a `!` in a rule to the destination, any `-g`, a
`-j` in `OUTPUT` that is not `DROP`, loopback's `ACCEPT` or one of the four, and a policy that is not `-P OUTPUT DROP`.
"""

from __future__ import annotations

import shlex

LOOPBACK_ACCEPT = "-A OUTPUT -o lo -j ACCEPT"
POLICY = "-P OUTPUT DROP"
SET_MARK = ["CONNMARK", "--set-xmark", "0x1/0x1"]


def target(line: str) -> list[str] | None:
    """The words after `-j` in one rule, or None when the rule has no `-j`."""
    words = shlex.split(line)
    return words[words.index("-j") + 1 :] if "-j" in words else None


def _holds(words: list[str], *pair: str) -> bool:
    return any(words[i : i + len(pair)] == list(pair) for i in range(len(words)))


def loopback(line: str) -> bool:
    """Whether a rule is loopback's `ACCEPT`, the one exact line, and no other rule that names lo."""
    return line == LOOPBACK_ACCEPT


def destination_rules(rules: str, address: str) -> list[str]:
    """The `OUTPUT` rules that name the destination, in the order iptables lists them."""
    return [line for line in rules.splitlines() if line.startswith("-A OUTPUT ") and f"-d {address}/32" in line]


def destination_problems(rules: str, address: str, uid: str) -> list[str]:
    """What breaks the shape above in an `iptables -S OUTPUT` listing; empty when it holds."""
    owned = destination_rules(rules, address)
    problems: list[str] = []
    accepts = [n for n, line in enumerate(owned) if target(line) == ["ACCEPT"]]
    if len(accepts) != 1 or accepts[0] != len(owned) - 1:
        problems.append(f"the rules to the destination need exactly one -j ACCEPT, the last of them; ACCEPT at {accepts}"
                        f" of {len(owned)}")
    others = owned[:-1] if owned else []
    bare = [line for line in others if target(line) is None]
    marks = [line for line in others if target(line) == SET_MARK]
    if len(others) != 3 or len(bare) != 2 or len(marks) != 1:
        problems.append(f"the rules before the ACCEPT need two with no -j and one -j {' '.join(SET_MARK)}, nothing else;"
                        f" found {len(others)}: {others}")
    for line in owned:
        words = shlex.split(line)
        if not (_holds(words, "--dport", "443") and _holds(words, "-m", "owner", "--uid-owner", uid)):
            problems.append(f"a rule to the destination without --dport 443 and the broker's owner match: {line}")
    for line in owned:
        if "!" in shlex.split(line):
            problems.append(f"a rule to the destination with a negated match: {line}")
    chain = rules.splitlines()
    for line in chain:
        if line.startswith("-P OUTPUT ") and line != POLICY:
            problems.append(f"the OUTPUT policy is not DROP: {line}")
        if not line.startswith("-A OUTPUT "):
            continue
        words = shlex.split(line)
        if "-g" in words:
            problems.append(f"an OUTPUT rule that goes to a chain: {line}")
        jump = target(line)
        if jump is not None and jump != ["DROP"] and not loopback(line) and line not in owned:
            problems.append(f"an OUTPUT rule that jumps to {' '.join(jump)}, neither DROP nor loopback's ACCEPT nor one"
                            f" of the broker's: {line}")
    return problems
