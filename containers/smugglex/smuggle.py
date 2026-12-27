#!/usr/local/bin/python
"""Knight's smugglex wrapper, the entrypoint of the smugglex image.

Knight's profile (profiles/web/smugglex.scan.yaml) hands this script seven
flags, each exactly once and each as two arguments, in any order:

    --address       the IP address the gate approved, IPv4 or IPv6
    --host-header   the call's target, a host name or an IP address, which
                    this script writes as the Host header
    --port          the one port the call names, 1 to 65535
    --scheme        http, the only scheme Knight runs smugglex on
    --rate          the scope's requests a second per target, 1 to 10000
    --max-payloads  payloads tried per check, 1 to MAX_PAYLOADS
    --timeout       seconds smugglex waits on one request, 1 to MAX_TIMEOUT

Each value is checked before anything runs, and any other argument, a flag
given twice, a flag missing or a value off its form ends the run with one
fixed line on standard error that quotes no value. Then the script runs
exactly one command, with no shell:

    /opt/knight/bin/smugglex http://<address>:<port>/ --vhost <host header>
        --json -c cl-te,te-cl,te-te,cl-edge -t <timeout> -d <delay>
        --max-payloads <n> --baseline-count 1 --no-color

smugglex writes --vhost into the Host line of every request as it stands
and never adds the port, so this script does, whenever the port is not 80:
a front end that picks its site by name and port would be probed as
another site without it. An IPv6 address goes in brackets.

The delay is sized for two of the longest runs of 28 unpaced requests, so the
runs one second can touch carry no more than the scope's rate: 2 x 28 x 1000 /
rate whole milliseconds, rounded up. smugglex sleeps it only between two
payloads of one check. The baseline and
method probes before a check, payload 0 of each check, the confirmation,
control and follow-up probes after a suspicious payload, and the
second-request probe after the last one go out with no pause, at most 28
requests in a row, or 76 at --max-payloads 1. Knight's harness refuses a
call whose scope rate is below that (run.smugglex_rate_refusal). A call
sends at most 4 x (10 + 9 x max-payloads) requests. smugglex connects to
the address alone, so no name is looked up,
and the target reaches the wire only as the Host header. No flag that sets a
proxy, sends a raw request, runs an exploit mode, adds a header or a cookie,
writes or reads a file, changes TLS checks, turns on verbose output, fuzzes
or fingerprints is ever passed. JSON mode skips smugglex's exploit modes in
any case.

smugglex gets nothing on standard input, and its standard error, which can
quote the target, is dropped. Its standard output is read up to MAX_OUTPUT
bytes, and the run is stopped at WALL_SECONDS. smugglex exits 1 when a check
found something and 0 when none did; on either, with a JSON object on
standard output, this script prints those bytes unchanged and exits 0.
Anything else prints nothing on standard output, one fixed line on standard
error, and exits 2. Knight's parser, parse.smugglex_json_v1, reads the JSON.
Standard library only.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import selectors
import subprocess
import sys
import time

BINARY = "/opt/knight/bin/smugglex"
# The four HTTP/1.1 checks Knight runs: the ones that need no HTTP/2 and no h2c upgrade.
CHECKS = ("cl-te", "te-cl", "te-te", "cl-edge")
# Requests smugglex sends to time a normal reply before each check, and as many method-matched probes, all with no
# pause: one, so the unpaced run the harness holds to the scope's rate stays short.
BASELINES = 1
# The longest run of requests smugglex sends with no pause, at --baseline-count 1 (src/knight/run.py SMUGGLEX_UNPACED,
# which the harness holds to the scope's rate). smugglex sleeps the delay only between two payloads of one check, so
# every run between two sleeps is at most this long: a paced payload and the up to eight probes that may follow it is
# 9, and at --max-payloads 2 every run is 28. The delay is sized for two of them, 2 x 28 x 1000 / rate whole
# milliseconds, rounded up: the sleeps between the runs one second touches lie inside it, so it touches fewer than
# rate / 56 + 1 runs, under rate / 2 + 28 requests, which is at most the rate from 56 up; below 56 the sleep is longer
# than a second, so a second touches one run.
UNPACED = 28
MAX_PAYLOADS = 78
MAX_TIMEOUT = 10
MAX_RATE = 10000
# smugglex prints one JSON document of four checks; its payloads and timings fit well under this.
MAX_OUTPUT = 4 * 1024 * 1024
# The longest a run may take. At the caps a slow target can hold smugglex past this, as each of up to
# 4 x (10 + 9 x 78) requests may run to its 10 second timeout; this clock stops it then, with its one line and no
# report. The profile's timeout_seconds, 3660, is above this, so this clock ends a run before Docker's stop does.
WALL_SECONDS = 3600
FLAGS = ("address", "host-header", "port", "scheme", "rate", "max-payloads", "timeout")
# A host name as the gate holds one (gate.rego, hostname): labels of letters, digits and inner dashes, 253 characters at most.
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
HOST_MAX = 253
FAILED = 2


class Refused(Exception):
    """A flag or a run Knight does not allow, in fixed words that quote no value."""


def _whole(value: str, least: int, most: int, words: str) -> int:
    # isdigit is true for digits of other scripts, so the value is held to ASCII; a leading zero is refused so each
    # number has one spelling.
    if not (value.isascii() and value.isdigit()) or (len(value) > 1 and value[0] == "0") or not least <= int(value) <= most:
        raise Refused(words)
    return int(value)


def _address(value: str) -> str:
    words = "the address is not an IP address"
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        raise Refused(words) from None
    if "%" in value or (ip.version == 6 and ip.scope_id):
        raise Refused(words)
    if ip.version == 4 and str(ip) != value:
        raise Refused(words)
    return f"[{ip.compressed}]" if ip.version == 6 else ip.compressed


def _host_header(value: str, port: int) -> str:
    """The Host header of the call's target: its name in lower case with no trailing dot, or its address in its one
    spelling, an IPv6 one in brackets, and the port when it is not 80, the port of the one scheme this script takes."""
    # Held to a host name or an address, so no control character, line break, space or port of the caller's reaches the
    # header, and a leading dash never reads as a flag.
    words = "the target is not a host name or an IP address"
    name = value.lower().removesuffix(".")
    if not value.isascii() or len(name) > HOST_MAX or "%" in name:
        raise Refused(words)
    try:
        ip = ipaddress.ip_address(name)
    except ValueError:
        labels = name.split(".")
        if labels[-1].isdigit() or not all(LABEL.fullmatch(label) for label in labels):
            raise Refused(words) from None
    else:
        ip = getattr(ip, "ipv4_mapped", None) or ip
        name = f"[{ip.compressed}]" if ip.version == 6 else ip.compressed
    return name if port == 80 else f"{name}:{port}"


def _given(argv: list[str]) -> dict[str, str]:
    if len(argv) != 2 * len(FLAGS):
        raise Refused("the flags are not the seven the profile passes, each once")
    given: dict[str, str] = {}
    for flag, value in zip(argv[0::2], argv[1::2], strict=True):
        name = flag[2:] if flag.startswith("--") else ""
        if name not in FLAGS or name in given:
            raise Refused("the flags are not the seven the profile passes, each once")
        given[name] = value
    return given


def command(argv: list[str]) -> list[str]:
    """The one smugglex command line Knight runs for these flags, or Refused."""
    given = _given(argv)
    address = _address(given["address"])
    port = _whole(given["port"], 1, 65535, "the port is not a whole number from 1 to 65535")
    host = _host_header(given["host-header"], port)
    if given["scheme"] != "http":
        raise Refused("the scheme is not http")
    rate = _whole(given["rate"], 1, MAX_RATE, f"the rate is not a whole number from 1 to {MAX_RATE}")
    payloads = _whole(given["max-payloads"], 1, MAX_PAYLOADS, f"the payload count is not a whole number from 1 to {MAX_PAYLOADS}")
    timeout = _whole(given["timeout"], 1, MAX_TIMEOUT, f"the timeout is not a whole number from 1 to {MAX_TIMEOUT}")
    delay = (2 * UNPACED * 1000 + rate - 1) // rate
    return [BINARY, f"http://{address}:{port}/", "--vhost", host, "--json", "-c", ",".join(CHECKS), "-t", str(timeout),
            "-d", str(delay), "--max-payloads", str(payloads), "--baseline-count", str(BASELINES), "--no-color"]


def _stop(proc: subprocess.Popen[bytes]) -> None:
    proc.kill()
    proc.wait()


def run(cmd: list[str]) -> bytes:
    """smugglex's standard output for `cmd`, read under the byte cap and the wall clock, or Refused."""
    deadline = time.monotonic() + WALL_SECONDS
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            env={"PATH": "/usr/local/bin:/usr/bin:/bin", "NO_COLOR": "1"}, close_fds=True)
    assert proc.stdout is not None
    out = bytearray()
    fd = proc.stdout.fileno()
    with selectors.DefaultSelector() as sel:
        sel.register(fd, selectors.EVENT_READ)
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                _stop(proc)
                raise Refused(f"smugglex ran past {WALL_SECONDS} seconds and was stopped")
            if not sel.select(timeout=left):
                continue
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            out += chunk
            if len(out) > MAX_OUTPUT:
                _stop(proc)
                raise Refused(f"smugglex printed more than {MAX_OUTPUT} bytes")
    proc.stdout.close()
    try:
        code = proc.wait(timeout=max(deadline - time.monotonic(), 0.01))
    except subprocess.TimeoutExpired:
        _stop(proc)
        raise Refused(f"smugglex ran past {WALL_SECONDS} seconds and was stopped") from None
    # 0: no check found anything; 1: a check found something. Anything else, a signal included, is a failure.
    if code not in (0, 1):
        raise Refused("smugglex failed")
    try:
        doc = json.loads(bytes(out).decode("utf-8"))
    except ValueError:
        raise Refused("smugglex printed no JSON object") from None
    if type(doc) is not dict:
        raise Refused("smugglex printed no JSON object")
    return bytes(out)


def main(argv: list[str]) -> int:
    try:
        out = run(command(argv))
    except Refused as exc:
        sys.stderr.write(f"smuggle: {exc}\n")
        sys.stderr.flush()
        return FAILED
    except OSError:
        sys.stderr.write("smuggle: smugglex could not be started\n")
        sys.stderr.flush()
        return FAILED
    sys.stdout.buffer.write(out)
    sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
