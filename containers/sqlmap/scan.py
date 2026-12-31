#!/usr/bin/env python3
"""Knight's wrapper around sqlmap: one detection run on one page of one address and one port, its output printed as it came.

It runs one sqlmap command, built here from the profile's flags, and never one a caller can add a switch to. It parses nothing
sqlmap prints: the text goes out as sqlmap wrote it, since sqlmap's license reads a program that runs it and parses its
results as a derived work, and one that shows its raw output as none.

- Detection alone: no switch that reads, dumps, writes or runs anything through an injection is ever passed.
- One request at a time, with the scope's rate as the pause before each (sqlmap's own --delay, --threads 1), no retry, and no
  redirect followed. The page is asked at the approved address, with the target as the Host header.
- sqlmap offers to report its own crash to its maker's GitHub, and --batch does not answer that question. It reads the answer
  from standard input, which is empty here, and takes none for no. The egress guard lets no such request out either.
- It gets a fixed environment, with no proxy name and no setting of sqlmap's, and writes its session to the call's own /tmp.

The last line is this program's own (ENDED or CUT) and says whether sqlmap ran to its end or was cut by the clock. A cut run
exits 0 all the same, so its output is kept as any finished call's and the operator can read what there was of it: no finding
and no word of a clean target is made of either. Exit 3: sqlmap stopped with an error. 2: refused before a request. Standard
library only.
"""

from __future__ import annotations

import argparse
import ipaddress
import math
import re
import subprocess
import sys

SQLMAP = "/opt/sqlmap/sqlmap.py"
OUTPUT = "/tmp/sqlmap"
MARGIN = 30  # seconds the run ends before the profile's timeout
USER_AGENT = "knight-sqlmap (authorized security test)"
PAGE = re.compile(r"(?![^?]*//)(?![^?]*/\.\.?(?:[/?]|$))/[A-Za-z0-9._~/-]{0,512}\?[A-Za-z0-9._~=&-]{1,256}")
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
ENVIRONMENT = {"HOME": "/tmp", "PATH": "/usr/local/bin", "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUNBUFFERED": "1"}
STOPPED, REFUSED = 3, 2
ENDED = "[knight] sqlmap ran to its end"
CUT = "[knight] INCOMPLETE: the clock cut sqlmap before its end, so what stands above is not the whole run"


def target_name(value: str) -> str:
    """The target as the Host header names it: lower case, no trailing dot, an address in its one form."""
    name = value.lower().removesuffix(".")
    try:
        ip = ipaddress.ip_address(name)
    except ValueError:
        if len(name) > 253 or not all(LABEL.fullmatch(label) for label in name.split(".")):
            raise argparse.ArgumentTypeError("not a host name or an IP address") from None
        return name
    return (getattr(ip, "ipv4_mapped", None) or ip).compressed


def page(value: str) -> str:
    # With no query there is no parameter to test, and sqlmap would ask for one.
    if PAGE.fullmatch(value) is None or value.endswith(("?", "&")) or "=" not in value:
        raise argparse.ArgumentTypeError("not a page of the origin with a query to test, such as /item?id=1")
    return value


def rate(value: str) -> float:
    number = float(value)
    if not 0 < number < math.inf:
        raise argparse.ArgumentTypeError("a rate above 0")
    return number


def port(value: str) -> int:
    if re.fullmatch(r"[1-9][0-9]{0,4}", value) is None or int(value) > 65535:
        raise argparse.ArgumentTypeError("a port from 1 to 65535")
    return int(value)


def bracketed(host: str) -> str:
    return f"[{host}]" if ":" in host else host


def command(args: argparse.Namespace) -> list[str]:
    """The one sqlmap command of a call."""
    host = bracketed(args.host) if args.port == 80 else f"{bracketed(args.host)}:{args.port}"
    return [sys.executable, "-B", SQLMAP, "--batch", f"--url=http://{bracketed(args.address)}:{args.port}{args.page}", f"--host={host}",
            f"--user-agent={USER_AGENT}", f"--level={args.level}", f"--risk={args.risk}", f"--delay={math.ceil(1000 / args.rate) / 1000}", "--threads=1",
            "--retries=0", f"--timeout={args.request_seconds}", "--ignore-redirects", "--ignore-proxy", "--ignore-stdin", "--skip-waf",
            "--disable-coloring", "--flush-session", f"--output-dir={OUTPUT}"]


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="scan.py", allow_abbrev=False)
    p.add_argument("--address", type=lambda v: str(ipaddress.ip_address(v)), required=True)
    p.add_argument("--host", type=target_name, required=True)
    p.add_argument("--port", type=port, required=True)
    p.add_argument("--scheme", choices=("http",), required=True)
    p.add_argument("--page", type=page, required=True, help="the one page to test, a path with a query")
    p.add_argument("--level", type=int, choices=(1, 2, 3), required=True)
    p.add_argument("--risk", type=int, choices=(1, 2, 3), required=True)
    p.add_argument("--rate", type=rate, required=True, help="requests per second, at most")
    p.add_argument("--request-seconds", type=int, choices=range(5, 31), required=True, metavar="5-30")
    p.add_argument("--timeout", type=int, required=True, help="the profile's timeout in seconds")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.timeout <= MARGIN:
        print("sqlmap: refused: the profile's timeout leaves the run no time", file=sys.stderr)
        return REFUSED
    try:
        # Its standard output is this program's own, so each line stands as sqlmap wrote it.
        done = subprocess.run(command(args), stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=ENVIRONMENT, cwd="/tmp", timeout=args.timeout - MARGIN, check=False)
    except subprocess.TimeoutExpired:
        print(f"\n{CUT}", flush=True)
        return 0
    if done.returncode != 0:
        print(f"sqlmap: stopped with exit {done.returncode}; what it had printed stands", file=sys.stderr)
        return STOPPED
    print(f"\n{ENDED}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
