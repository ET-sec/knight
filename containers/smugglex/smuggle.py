#!/usr/local/bin/python
"""Knight's smugglex wrapper, the entrypoint of the smugglex image.

Knight's profile (profiles/web/smugglex.scan.yaml) hands this script seven
flags, each exactly once and each as two arguments, in any order:

    --address       the IP address the gate approved, IPv4 or IPv6
    --host-header   the call's target, a host name or an IP address, which
                    this script writes as the Host header
    --port          the one port the call names, 1 to 65535
    --scheme        http or https
    --every-ms      the least milliseconds between two requests of this call,
                    1 to MAX_EVERY: its share of the signed scope's rate
    --max-payloads  payloads tried per check, 1 to MAX_PAYLOADS
    --timeout       seconds smugglex waits on one request, 1 to MAX_TIMEOUT

Each value is checked before anything runs, and any other argument, a flag
given twice, a flag missing or a value off its form ends the run with one
fixed line on standard error that quotes no value. Then the script runs
smugglex once for each check of CHECKS, in that order and one after another,
each time with no shell:

    /opt/knight/bin/smugglex http://127.0.0.1:<pipe>/?knightcb=<word>
        --vhost <host header> --json -c <check> -t <timeout> -d 0
        --max-payloads <n> --baseline-count 1 --no-color

smugglex 0.4.0 prints its report once, at its very end, and its checks share
nothing, so four runs of one check each send what one run of four sends, in
the same order, and a run the clock stops keeps what the ended checks found.

smugglex writes --vhost into the Host line of every request as it stands
and never adds the port, so this script does, whenever the port is not the
scheme's own, 80 or 443: a front end that picks its site by name and port
would be probed as another site without it. An IPv6 address goes in brackets.

The pipe. smugglex speaks plain http to Knight's pipe (tlspipe.py) on the
loopback address, one pipe for each check, and the pipe speaks http or https
to the approved address and nothing else. It holds two things smugglex cannot.
The rate: smugglex pauses between two payloads alone and sends up to 28
requests in a row, so the pipe waits --every-ms before each dial, the same for
every request, and smugglex's own pause is 0. smugglex counts that wait in every
answer, so its timeout gets the wait on top, and this script takes the wait off
the durations it prints. The certificate: over https the pipe checks it for
the call's target before a byte of smugglex's goes out. One that fails ends the
call: this script stops smugglex and prints {"knight_run": {"refused": <a word
of tlspipe.FAULTS>, "opened": <the connections that had passed>}}, with
"dropped", the count of the checks that had ended before, when there were any,
"reported", the ones of them that had called the target vulnerable, and nothing else. The report names the approved address and never the pipe's
own. A check none of whose connections reached the target ends the call too,
since smugglex skips a request it cannot send and would call the check clean.

The visitors (visitor.py). Every request smugglex writes a line for carries the
run's word in the address, /?knightcb=<word>, so a broken answer a cache keeps
stays where nobody else asks for it. Before the first check this script looks
whether the cache keeps two such addresses apart. One that keeps the page and does
not show it, or that shows by what it does that it gives one copy to both,
ends the call with the word cache_shared. A site whose cache keeps no copy of the
page, or that shows no cache, is tested. After each check, once the site answers
new addresses of the run's as before, it looks at the page as a visitor gets it.
When something of the run stands there the call ends with the word page_left, and
when the site does not settle or gives no page, with not_looked: a look at once
could meet a hidden piece itself and leave the broken answer it looks for. The
run's word is said on standard error before the first request. What the piece hidden in a request does to the next request
on a connection the front end shares is what smugglex tests for, and no word in
an address can keep that from a stranger: so the target must be marked staging.

A call sends at most 4 x (10 + 9 x max-payloads) requests of smugglex's and
LOOKS of its own. No name is looked up: the target reaches the wire only
as the Host header and, over https, as the name the certificate is asked for.
No flag that sets a proxy, sends a raw request, runs an exploit mode, adds a
header or a cookie, writes or reads a file, changes TLS checks, turns on verbose
output, fuzzes or fingerprints is ever passed. JSON mode skips smugglex's
exploit modes in any case.

smugglex gets nothing on standard input, and its standard error, which can
quote the target, is dropped. Its standard output is read up to MAX_OUTPUT
bytes for the whole call, and the call is stopped at WALL_SECONDS. smugglex
exits 1 when a check found something and 0 when none did; on either, with
one report of the one check it was asked for on standard output, the report
is kept. This script joins the four into one document of smugglex's own
shape, prints it and exits 0. The document holds one key more, knight_run,
when the clock stopped the call or the pipe met trouble: `ended`, the checks
that ran to their end, `stopped`, the one the clock stopped or null,
`not_run`, the ones never started, and `pipe`, for each ended check that met
some, the pipe's counts of TROUBLE above 0. A call stopped before any check
ended prints knight_run alone.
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
from typing import Any, NamedTuple

import tlspipe
import visitor

BINARY = "/opt/knight/bin/smugglex"
# The four HTTP/1.1 checks Knight runs: the ones that need no HTTP/2 and no h2c upgrade.
CHECKS = ("cl-te", "te-cl", "te-te", "cl-edge")
# Requests smugglex sends to time a normal reply before each check, and as many method-matched probes, all with no
# pause: one, so the unpaced run the harness holds to the scope's rate stays short.
BASELINES = 1
MAX_PAYLOADS = 78
MAX_TIMEOUT = 10
# The most milliseconds between two requests: one a second, shared by 60 calls.
MAX_EVERY = 60_000
# smugglex prints one JSON document for each check; the payloads and timings of all four fit well under this.
MAX_OUTPUT = 4 * 1024 * 1024
# The longest the four checks may take together. At the caps a slow target can hold smugglex past this, as each of up to
# 4 x (10 + 9 x 78) requests may run to its 10 second timeout; this clock stops it then, and the report holds the checks
# that ended. The profile's timeout_seconds, 3660, is above this, so this clock ends a run before Docker's stop does.
WALL_SECONDS = 3600
# How often a run looks whether the pipe has ended the call.
LOOK_SECONDS = 0.2
# The most requests of this script's own: the page as a visitor gets it and one address of the run's before the run, the look at the
# cache, two askings and visitor.ROUNDS times two more, or four more of a cache that says nothing, and after each check the ones that
# wait for the site to settle and the page again.
LOOKS = 2 + 2 + 2 * visitor.ROUNDS + len(CHECKS) * (visitor.SETTLE_TRIES + visitor.LOOK_TRIES)
# Seconds between the first two askings for one address, so a cache that stores an answer a moment after it sends it has stored it.
KEY_GAP = 2.0
WORD = re.compile(rb"cb[0-9]{12}")
NO_OBJECT = "smugglex printed no JSON object"
SCHEMES = {"http": 80, "https": 443}  # each with the port its Host header leaves out
LOOPBACK = "127.0.0.1"
# The key of Knight's own in the printed document. smugglex never writes it.
RUN_KEY = "knight_run"
# What of the pipe's counts may have changed what a check judged by. smugglex reads a reset as an error and skips the request,
# so after `refused`, `tls_failed` or `second` a check that found nothing tried less than it says. It reads a wait that runs
# out as a sign of a hole, so after `left`, a handshake smugglex did not wait for, a check may have found a slow handshake.
# `cut` is a close with no TLS close message, which reaches smugglex as an ordinary close, so a cut reply reads as a whole one.
TROUBLE = ("refused", "tls_failed", "second", "left", "cut")
SUMMARY = ("total_targets", "vulnerable_targets", "total_checks", "vulnerable_checks")
FLAGS = ("address", "host-header", "port", "scheme", "every-ms", "max-payloads", "timeout")
# A host name as the gate holds one (gate.rego, hostname): labels of letters, digits and inner dashes, 253 characters at most.
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
HOST_MAX = 253
FAILED = 2


class Refused(Exception):
    """A flag or a run Knight does not allow, in fixed words that quote no value."""


class Fault(Exception):
    """The pipe or a look at the page ended the call: its word of tlspipe.FAULTS or visitor.FAULTS, how many connections had passed before, and which checks had
    ended, each with whether it had reported a hole; their reports are dropped with it."""

    def __init__(self, word: str, opened: int, ended: dict[str, bool]) -> None:
        super().__init__(word)
        self.word, self.opened, self.ended = word, opened, dict(ended)

    def said(self) -> dict[str, Any]:
        """What the script prints of it. A hole most easily makes a site not settle, so a check that reported one is named."""
        reported = [check for check, found in self.ended.items() if found]
        return {"refused": self.word, "opened": self.opened, **({"dropped": len(self.ended)} if self.ended else {}), **({"reported": reported} if reported else {})}


class Call(NamedTuple):
    address: str
    target: str  # the call's target with no brackets, the name a certificate is checked for
    host: str  # the Host header
    port: int
    scheme: str
    payloads: int
    timeout: int
    every_ms: int
    word: str  # the run's, in the address of every request

    @property
    def origin(self) -> str:
        """The approved origin, which the report names."""
        return f"{self.scheme}://{_bracketed(self.address)}:{self.port}/"


def _whole(value: str, least: int, most: int, words: str) -> int:
    # isdigit is true for digits of other scripts, so the value is held to ASCII; a leading zero is refused so each
    # number has one spelling.
    if not (value.isascii() and value.isdigit()) or (len(value) > 1 and value[0] == "0") or not least <= int(value) <= most:
        raise Refused(words)
    return int(value)


def _bracketed(name: str) -> str:
    return f"[{name}]" if ":" in name else name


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
    return ip.compressed


def _target(value: str) -> str:
    """The call's target: its name in lower case with no trailing dot, or its address in its one spelling, without brackets."""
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
        return name
    return (getattr(ip, "ipv4_mapped", None) or ip).compressed


def _host_header(target: str, port: int, scheme: str) -> str:
    """The Host header of the call's target, an IPv6 address in brackets, and the port when it is not the scheme's own."""
    return _bracketed(target) if port == SCHEMES[scheme] else f"{_bracketed(target)}:{port}"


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


def parse_flags(argv: list[str]) -> Call:
    """The call these flags name, or Refused."""
    given = _given(argv)
    address = _address(given["address"])
    port = _whole(given["port"], 1, 65535, "the port is not a whole number from 1 to 65535")
    target = _target(given["host-header"])
    scheme = given["scheme"]
    if scheme not in SCHEMES:
        raise Refused("the scheme is not http or https")
    every = _whole(given["every-ms"], 1, MAX_EVERY, f"the wait is not a whole number of milliseconds from 1 to {MAX_EVERY}")
    payloads = _whole(given["max-payloads"], 1, MAX_PAYLOADS, f"the payload count is not a whole number from 1 to {MAX_PAYLOADS}")
    timeout = _whole(given["timeout"], 1, MAX_TIMEOUT, f"the timeout is not a whole number from 1 to {MAX_TIMEOUT}")
    return Call(address, target, _host_header(target, port, scheme), port, scheme, payloads, timeout, every, visitor.buster())


def command(call: Call, check: str, url: str) -> list[str]:
    """The one smugglex command line Knight runs for `check` of this call, at `url`, the pipe's. smugglex counts whole seconds, so
    its timeout is the call's and the pipe's wait, rounded up."""
    return [BINARY, url, "--vhost", call.host, "--json", "-c", check, "-t", str(call.timeout + -(-call.every_ms // 1000)), "-d", "0",
            "--max-payloads", str(call.payloads), "--baseline-count", str(BASELINES), "--no-color"]


def _stop(proc: subprocess.Popen[bytes]) -> None:
    proc.kill()
    proc.wait()


def _printed(cmd: list[str], deadline: float, room: int, pipe: tlspipe.Pipe) -> bytes | None:
    """smugglex's standard output for `cmd`, at most `room` bytes of it, or None when the clock or the pipe stopped it."""
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            env={"PATH": "/usr/local/bin:/usr/bin:/bin", "NO_COLOR": "1"}, close_fds=True)
    assert proc.stdout is not None
    out = bytearray()
    fd = proc.stdout.fileno()
    with proc.stdout, selectors.DefaultSelector() as sel:
        sel.register(fd, selectors.EVENT_READ)
        while True:
            left = deadline - time.monotonic()
            if left <= 0 or pipe.faulted.is_set():
                _stop(proc)
                return None
            if not sel.select(timeout=min(left, LOOK_SECONDS)):
                continue
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            out += chunk
            if len(out) > room:
                _stop(proc)
                raise Refused(f"smugglex printed more than {MAX_OUTPUT} bytes")
    try:
        code = proc.wait(timeout=max(deadline - time.monotonic(), 0.01))
    except subprocess.TimeoutExpired:
        _stop(proc)
        return None
    # 0: the check found nothing; 1: it found something. Anything else, a signal included, is a failure.
    if code not in (0, 1):
        raise Refused("smugglex failed")
    return bytes(out)


def _once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    held = dict(pairs)
    if len(held) != len(pairs):
        raise ValueError("a key is repeated")
    return held


def _no_number(_word: str) -> Any:
    raise ValueError("not a number JSON holds")


def _report(printed: bytes, check: str, url: str) -> dict[str, Any]:
    """smugglex's report of the one check it was asked for at `url`, or Refused. The parser holds the check itself."""
    try:
        doc = json.loads(printed.decode("utf-8"), object_pairs_hook=_once, parse_constant=_no_number)
    except (ValueError, RecursionError):
        raise Refused(NO_OBJECT) from None
    if type(doc) is not dict:
        raise Refused(NO_OBJECT)
    words = "smugglex's report is not of the one check and address it was given"
    results = doc.get("results")
    if RUN_KEY in doc or type(results) is not list or len(results) != 1 or type(results[0]) is not dict:
        raise Refused(words)
    checks, summary = results[0].get("checks"), doc.get("summary")
    if (results[0].get("target") != url or type(checks) is not list or len(checks) != 1 or type(checks[0]) is not dict
            or checks[0].get("check_type") != check or type(checks[0].get("vulnerable")) is not bool):
        raise Refused(words)
    found = int(checks[0]["vulnerable"])
    if summary != dict(zip(SUMMARY, (1, found, 1, found), strict=True)):
        raise Refused("smugglex's report does not agree with its own summary")
    return doc


def _renamed(value: Any, pipe: str, origin: str) -> Any:
    """`value` with the pipe's own host and port written as the approved ones in every text it holds."""
    if type(value) is str:
        return value.replace(pipe, origin)
    if type(value) is list:
        return [_renamed(item, pipe, origin) for item in value]
    if type(value) is dict:
        return {_renamed(key, pipe, origin): _renamed(item, pipe, origin) for key, item in value.items()}
    return value


def _joined(call: Call, reports: list[dict[str, Any]]) -> dict[str, Any]:
    """One document of smugglex's shape from the reports of the checks that ended: each part as the first report gives it, the
    checks in their order, and the summary counted over them. A key one report alone holds stays, so the parser reads it."""
    doc: dict[str, Any] = {}
    result: dict[str, Any] = {}
    for report in reports:
        for key, value in report.items():
            doc.setdefault(key, value)
        for key, value in report["results"][0].items():
            result.setdefault(key, value)
    checks = [report["results"][0]["checks"][0] for report in reports]
    found = sum(check["vulnerable"] for check in checks)
    doc["results"] = [{**result, "target": call.origin, "checks": checks}]
    doc["summary"] = dict(zip(SUMMARY, (1, int(found > 0), len(checks), found), strict=True))
    return doc


def _piped(call: Call) -> tlspipe.Pipe:
    try:
        return tlspipe.Pipe(call.address, call.port, call.target, call.scheme, call.every_ms / 1000)
    except (tlspipe.Refused, OSError):
        raise Refused("the pipe could not be started") from None


def _less_the_wait(report: dict[str, Any], call: Call) -> dict[str, Any]:
    """`report` with the pipe's wait taken off each duration of its one check, so it holds what the target took."""
    check = report["results"][0]["checks"][0]
    for key in ("normal_duration_ms", "attack_duration_ms"):
        if type(check.get(key)) is int:
            check[key] = max(0, check[key] - call.every_ms)
    return report


class Visits:
    """This script's own looks at the page, through a pipe of its own each time, so they wait and are checked as smugglex's requests
    are. `opened` counts their connections."""

    def __init__(self, call: Call) -> None:
        self.call, self.opened = call, 0
        self.before: visitor.Look | None = None
        self.worded: visitor.Look | None = None
        # Every word of the run's own that went out, smugglex's and those of these looks.
        self.words = {call.word.encode("ascii")}

    def _drawn(self) -> str:
        word = visitor.buster()
        self.words.add(word.encode("ascii"))
        return word

    def _with(self, look: Any, ended: dict[str, bool], passed: int = 0) -> Any:
        """What `look` finds through a pipe of its own. `passed` connections of smugglex's had gone before, for a Fault's count."""
        pipe = _piped(self.call)
        try:
            found = look(visitor.ask_through(pipe.start(), self.call.host, self.call.timeout + self.call.every_ms / 1000))
        except OSError:
            raise Refused("the pipe could not be started") from None
        finally:
            pipe.stop()
            self.opened += pipe.counts["opened"]
        if pipe.fault is not None:
            raise Fault(pipe.fault, self.opened + passed, ended)
        return found

    def first(self) -> None:
        """The page as a visitor gets it, and whether the cache keeps the run's addresses to itself: Fault when it does not, and when one
        of the askings got no answer to judge it by, since nothing has been sent yet."""
        def look(ask: visitor.Ask) -> str:
            # The bare page first: a cold cache that gives one copy to every address would keep the run's own as the front page.
            self.before, self.worded = ask(None), ask(self._drawn())

            def pause() -> None:
                time.sleep(KEY_GAP)

            said = visitor.apart(ask, self._drawn, pause, pages=False)
            return visitor.told_apart(ask, self._drawn, pause) if said == visitor.SILENT else said

        sys.stderr.write(f"smuggle: every request of this run asks for an address with {visitor.BUSTER}={self.call.word} or another such word\n")
        sys.stderr.flush()
        said = self._with(look, {})
        if self.before is None or self.worded is None:
            raise Refused("the page gave no answer before the run")
        if said in (visitor.UNPROVEN, visitor.UNANSWERED) or not visitor.readable(self.before):
            raise Fault(visitor.CACHE_SHARED if said == visitor.UNPROVEN else visitor.NOT_LOOKED, self.opened, {})
        sys.stderr.write(f"smuggle: what the target's cache showed: {said}\n")
        sys.stderr.flush()

    def again(self, opened: int, ended: dict[str, bool]) -> None:
        """Fault when something of the run stands in the page a visitor gets now, or when nothing says what does. `opened` connections of
        smugglex's had passed."""
        before, worded = self.before, self.worded
        assert before is not None and worded is not None

        def look(ask: visitor.Ask) -> str | None:
            if not visitor.settled(ask, self._drawn, worded):
                return visitor.NOT_LOOKED
            return visitor.left(before, lambda: ask(None), self.words, WORD)

        found = self._with(look, ended, opened)
        if found is not None:
            raise Fault(found, self.opened + opened, ended)


def run(call: Call) -> dict[str, Any]:
    """The document of the call: every check run on its own under the one byte cap and the one clock. Refused when smugglex
    failed, and Fault when the pipe ended the call."""
    # The last look at the page has its time too, so this clock and not Docker's ends a slow call.
    reserve = (visitor.SETTLE_TRIES + visitor.LOOK_TRIES) * (call.timeout + call.every_ms / 1000)
    deadline = time.monotonic() + WALL_SECONDS - min(WALL_SECONDS / 2, reserve)
    reports: list[dict[str, Any]] = []
    trouble: dict[str, dict[str, int]] = {}
    ends: dict[str, bool] = {}
    room, opened, stopped, begun = MAX_OUTPUT, 0, None, 0
    visits = Visits(call)

    def after(why: str) -> Refused:
        """The failure `why` of a check, once the page has been looked at, since a hole is what most easily makes smugglex fail and its
        pieces are out by then. Fault when the look finds a page of the run there, which is more to know than the failure."""
        if not opened:
            return Refused(why)
        try:
            visits.again(opened, ends)
        except Fault as fault:
            if fault.word != visitor.NOT_LOOKED:
                raise
            return Refused(f"{why}; and the page could not be looked at after it")
        return Refused(why)

    visits.first()
    for check in CHECKS:
        if time.monotonic() >= deadline:
            break
        begun += 1
        # A pipe for each check, so what it counts is that check's alone, and final before the next one starts.
        pipe = _piped(call)
        failed = None
        printed = None
        try:
            at = f"{LOOPBACK}:{pipe.start()}"
            url = f"http://{at}/?{visitor.BUSTER}={call.word}"
            printed = _printed(command(call, check, url), deadline, room, pipe)
        except Refused as exc:
            failed = str(exc)
        finally:
            pipe.stop()
        opened += pipe.counts["opened"]
        if pipe.fault is not None:
            raise Fault(pipe.fault, visits.opened + opened, ends)
        if failed is not None:
            raise after(failed)
        if printed is None:
            stopped = check
            visits.again(opened, ends)
            break
        if pipe.counts["connections"] and not pipe.counts["opened"]:
            raise after("no request of a check reached the target")
        room -= len(printed)
        try:
            report = _report(printed, check, url)
        except (Refused, UnicodeEncodeError, RecursionError) as exc:
            raise after(str(exc) if isinstance(exc, Refused) else NO_OBJECT) from None
        # The payload is what went to the target, so the pipe's own address in it would be a request Knight never means.
        if at in str(report["results"][0]["checks"][0].get("payload")):
            raise after("smugglex sent the pipe's own address to the target")
        report = _less_the_wait(_renamed(report, at, f"{_bracketed(call.address)}:{call.port}"), call)
        met = {word: pipe.counts[word] for word in TROUBLE if pipe.counts[word]}
        if met:
            trouble[check] = met
        reports.append(report)
        ends[check] = report["results"][0]["checks"][0]["vulnerable"]
        visits.again(opened, ends)
    ended = CHECKS[:len(reports)]
    said = {"ended": list(ended), "stopped": stopped, "not_run": list(CHECKS[begun:]), "pipe": trouble}
    doc = _joined(call, reports) if reports else {}
    return {**doc, RUN_KEY: said} if trouble or ended != CHECKS else doc


def main(argv: list[str]) -> int:
    try:
        try:
            doc = run(parse_flags(argv))
        except Fault as fault:
            doc = {RUN_KEY: fault.said()}
        out = json.dumps(doc, ensure_ascii=False, indent=2).encode("utf-8") + b"\n"
        if len(out) > MAX_OUTPUT:
            raise Refused(f"smugglex printed more than {MAX_OUTPUT} bytes")
    except Refused as exc:
        sys.stderr.write(f"smuggle: {exc}\n")
        sys.stderr.flush()
        return FAILED
    except (UnicodeEncodeError, RecursionError):
        sys.stderr.write(f"smuggle: {NO_OBJECT}\n")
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
