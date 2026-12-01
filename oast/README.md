# The callback listener

Knight's own out-of-band application security testing (OAST) server. It runs on
the lab network inside knight-net and waits for the lab application to call back
when a blind weakness is reached. A blind lab weakness counts as confirmed only
when a callback to this listener is seen. A call that names OAST plants this
listener's address in the requests it sends and never dials it: the callback
comes from the lab application. So the call's guard opens its one approved
target and nothing else, and a connection from the scan's own container to this
listener is dropped ([decision 0023](../docs/decisions/0023-network-modes.md),
the notes of 2026-11-29). An OAST call never takes it as its target; a call
that is not an OAST call is not checked against the listener's address, so under
a scope that covers the listener such a call could target it.
It carries no callback finding.

In this milestone the listener shares the lab network, `knight-lab`, which keeps
exactly one network. What keeps an OAST call from reaching anything but its
approved target is the per-call guard, and what proves the address it plants is
this listener is the gate's listener-identity rule, not a network of the
listener's own; a callback network
of its own is a later slice, for callbacks designed to arrive from outside the
lab. The harness starts the listener on the lab network with every capability
dropped and no new privileges, from an image pinned by digest.

## Why Knight's own listener, not interactsh

The milestone plan named a self-hosted interactsh server as the default. It does
not fit: interactsh catches an interaction by delegating a
domain to the server and resolving its wildcard subdomains to it. The lab has no
public ingress and no delegated domain, and the lab's
resolver answers only the fixed `.lab.test` names, not wildcards, so the
callback name would never resolve to the server. The fallback, this
small listener of Knight's own, is what is built.

## What it records

`listener.py` answers every request it records with a fixed empty 200 and
writes one line per interaction. It records a request whose line is three words
and that it read whole inside its total deadline; any other request line, and a
request its deadline cut, get no line. Each line holds only closed, fixed fields: the interaction's index,
the protocol word (`http`), the method word from a closed set (anything else is
`other`), the call token the request carried in its path if one is there (a
UUID of 8-4-4-4-12 lowercase hexadecimal characters joined by hyphens, else null), the SHA-256 of the raw
request bytes, and the request's length. The record holds no header, path tail
or body the caller controls. `src/knight/parse.py`'s `callback_v1` reads these
lines back into typed records, and the verifier matches each token against the
tokens the finding's own scan recorded it sent at that place: an interaction
whose token matches none is recorded and never confirms.

The raw bytes are written under their own hash inside this container, to a
temporary name that is then renamed, so the hash name holds a whole request or
nothing. They stay there. The record lines are appended to a log file beside
them, `interactions.jsonl`, never written to standard output: Knight copies that
file out with `docker cp` under its own cap, seals it as evidence and never copies the raw bytes out, and `knight lab down` removes them. So the hash
in a line, and in a report that cites it, is the listener's own figure for
bytes Knight does not keep, and nothing can check it afterwards.

## The image

Standard library only, so nothing is installed. The base is pinned by digest, the
same one the agent probe, the replay tool and the crawler use. Knight builds the
image locally and tags it by the hash of this folder. pip, ensurepip and every
shell are removed, and the build fails if pip or ensurepip is left.
