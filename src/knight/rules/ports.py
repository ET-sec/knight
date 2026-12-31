"""Two slow rules on a target's ports, for rule set all-1: the sweep of every TCP port, and nmap's scripts that only look.

`scout.every-port` plans one naabu sweep of ports 1 to 65535 once web-1's two narrower sweeps have been asked for. A finished
sweep of every port by either scanner ends it, whole or in every slice of one set. Where a finished sweep left ports out, a
person chose to spare something there, a printer or a controller: no rule of the set sweeps that target again, and none asks a
service scan or a script about those ports (`spared`), and a note says so.

`scout.look-scripts` plans nmap's look scripts, each set on the open ports whose service it fits, by the name nmap gave the
port. The target chose what nmap heard, so a name picks among nine fixed sets and nothing else: no name reaches a job or a
note. A port nmap could not name gets the set that reads a banner. The set that reads the finished scan's own results goes
over every named port, and again when a wider sweep has found more.

Both are bounded, since a target may answer on every port: SET_PORTS ports for one set, and MAX_NAMED ports a service scan is
asked about in all (`named`), past which a note says what is left. The rule set holds both back until the quicker jobs of the
same target are done, and ranks them last (all_1.SLOW). Pure: no clock, no files, no network.
"""

from __future__ import annotations

from typing import Any

EVERY_RULE, LOOK_RULE, NAME_RULE = "scout.every-port", "scout.look-scripts", "scout.identify-services"
SWEEPERS = ("naabu", "nmap")
EVERY, WIDE = "all", "top1000"
# The most ports one set is asked to look at on one target, in one call, and the most ports nmap's service scan is asked
# about on one target in all: what the top 1000 can hold, and as many again from the sweep of every port.
SET_PORTS, MAX_NAMED = 20, 2000
# The most ports one call may list (the profile's port_list).
CALL_PORTS = 1000

FINISHED, REST, TLS = "finished_scan", "monitoring_and_middleware", "tls"
# Which set looks at a port, by the name nmap gives its service, without the ssl/ it puts before one inside TLS. One name may
# fit several sets. The names are the ones nmap 7.993 knows: "web" holds every name its scripts take for HTTP and "tls" every
# name they take for TLS, both lists of nselib/shortport.lua, and the services nselib/sslcert.lua starts TLS inside of.
SETS: dict[str, frozenset[str]] = {
    "web": frozenset({"http", "https", "ipp", "http-alt", "https-alt", "vnc-http", "oem-agent", "soap", "http-proxy", "caldav", "carddav", "webdav", "ajp13", "couchdb", "hbase"}),
    "remote_access": frozenset({"ssh", "telnet", "telnets", "ms-wbt-server", "vnc", "X11", "eppc", "tn3270"}),
    "mail_and_chat": frozenset({"smtp", "smtps", "submission", "imap", "imaps", "pop3", "pop3s", "nntp", "snews", "irc", "ircs", "sip", "sip-tls", "icap"}),
    "files_and_shares": frozenset({"microsoft-ds", "netbios-ssn", "nfs", "rpcbind", "mountd", "afp", "rsync", "iscsi", "isns", "nbd", "ndmp", "ncp", "gopher", "daap"}),
    "databases": frozenset({"mysql", "mongodb", "mongod", "ms-sql-s", "redis", "memcached", "memcache", "ldap", "ldaps", "ldapssl", "vp3"}),
    "names": frozenset({"domain", "domain-s"}),
    TLS: frozenset({"ftps", "ftps-data", "ftps-control", "https", "https-alt", "imaps", "ircs", "ldapssl", "ldaps", "ms-wbt-server", "pop3s", "sip-tls", "smtps", "telnets", "tor-orport",
                    "snews", "domain-s", "ftp", "nntp", "imap", "ldap", "lmtp", "pop3", "postgresql", "smtp", "submission", "mysql", "xmpp", "xmpp-client", "xmpp-server", "vnc", "ms-sql-s"}),
    # The set of the rest, for the names another set takes too and one of its own scripts fits: a print server's queues.
    REST: frozenset({"ipp"}),
}

Jobs = tuple[list[dict[str, Any]], list[dict[str, str]]]


def _finished(done: list[dict[str, Any]], target: str, tools: tuple[str, ...]) -> list[dict[str, Any]]:
    """The inputs of each finished scout call of these tools on the target."""
    return [j["inputs"] for j in done if isinstance(j, dict) and j.get("lane") == "scout" and j.get("tool") in tools and j.get("target") == target and isinstance(j.get("inputs"), dict)]


def swept_whole(target: str, done: list[dict[str, Any]]) -> bool:
    """Whether a finished sweep tried every TCP port of the target, whole or in every slice of one set, with none left out.
    One told to stop after a time (naabu's stop_after) may never have asked the rest, and a job does not say whether it was cut, so
    it counts for none."""
    slices: dict[str, set[str]] = {}
    for inputs in _finished(done, target, SWEEPERS):
        if inputs.get("port_profile") != EVERY or inputs.get("exclude_ports") or inputs.get("stop_after"):
            continue
        part = inputs.get("slice")
        if not part:
            return True
        nth, _, of = str(part).partition("/")
        slices.setdefault(of, set()).add(nth)
    return any(of.isdecimal() and had == {str(n) for n in range(1, int(of) + 1)} for of, had in slices.items())


def spared(target: str, done: list[dict[str, Any]]) -> set[int]:
    """The ports a person left out of a finished sweep of the target."""
    return {p for i in _finished(done, target, SWEEPERS) if isinstance(i.get("exclude_ports"), list) for p in i["exclude_ports"] if type(p) is int}


def every_port(target: str, done: list[dict[str, Any]]) -> Jobs:
    """Rule scout.every-port for one target."""
    sweeps = _finished(done, target, SWEEPERS)
    if swept_whole(target, done):
        return [], []
    if spared(target, done):
        return [], [{"entry": target, "why": "a finished sweep here left ports out by hand, so no rule sweeps this target again or asks about those ports; sweep the rest by hand and leave out the same ones"}]
    if not any(i.get("port_profile") == WIDE for i in sweeps):
        return [], []
    return [{"rule": EVERY_RULE, "lane": "scout", "tool": "naabu", "profile": None, "mode": EVERY, "inputs": {"port_profile": EVERY}, "suffix": "",
             "why": "only the top 1000 ports have been scanned, and a service can listen on any of the 65,535"}], []


def named(target: str, jobs: list[dict[str, Any]], done: list[dict[str, Any]]) -> Jobs:
    """web-1's jobs with its service scan held to MAX_NAMED ports in all and to none a person spared, and the note for the cap."""
    left_out = spared(target, done)
    asked = {p for i in _finished(done, target, ("nmap",)) if i.get("port_profile") == "listed" and isinstance(i.get("ports"), list) for p in i["ports"] if type(p) is int}
    out, notes = [], []
    for job in jobs:
        if job["rule"] == NAME_RULE:
            fits = [p for p in job["inputs"]["ports"] if p not in left_out]
            kept = fits[: max(MAX_NAMED - len(asked), 0)]
            if len(kept) < len(fits):
                notes.append({"entry": target, "why": f"a service scan asks about {MAX_NAMED} open ports of a target at the most, the cap this rule set sets, so no rule asks about the rest; "
                              "a host that answers on so many often answers on all of them, so look at one by hand"})
            if not kept:
                continue
            if kept != job["inputs"]["ports"]:
                job = {**job, "inputs": {**job["inputs"], "ports": kept}, "why": f"{_open(len(kept))} found that no service scan has looked at"}
        out.append(job)
    return out, notes


def _open(n: int) -> str:
    return "1 open port" if n == 1 else f"{n} open ports"


def _sets(name: Any) -> set[str]:
    """The sets that look at a port nmap gave this service name."""
    plain = name if isinstance(name, str) else ""
    inside = plain.removeprefix("ssl/")
    found = {word for word, names in SETS.items() if inside in names}
    return (found if found - {TLS} else found | {REST}) | ({TLS} if inside != plain else set())


def look_scripts(target: str, done: list[dict[str, Any]], nodes: list[dict[str, Any]]) -> Jobs:
    """Rule scout.look-scripts for one target: one call for each set that fits a port no finished call of that set looked at."""
    left_out = spared(target, done)
    fits: dict[str, set[int]] = {}
    for n in nodes:
        # A port only a sweep has seen carries no basis for its service (web_1._unidentified): nmap names it first.
        if (isinstance(n, dict) and n.get("kind") == "service" and n.get("host") == f"host:{target}" and n.get("protocol") == "tcp" and n.get("state") == "open"
                and type(n.get("port")) is int and 1 <= n["port"] <= 65535 and n["port"] not in left_out and "service" in (n.get("basis") if isinstance(n.get("basis"), dict) else {})):
            for word in {FINISHED, *_sets(n.get("service"))}:
                fits.setdefault(word, set()).add(n["port"])
    looked: dict[str, set[int]] = {}
    for inputs in _finished(done, target, ("nmap-scripts",)):
        if isinstance(inputs.get("script_set"), str) and isinstance(inputs.get("ports"), list):
            looked.setdefault(inputs["script_set"], set()).update(p for p in inputs["ports"] if type(p) is int)
    jobs, notes = [], []
    for word, ports in sorted(fits.items()):
        had = looked.get(word, set())
        # The finished scan's set compares the ports with each other, so it takes all of them again when there is a new one.
        most, left = (CALL_PORTS, sorted(ports if ports - had else ())) if word == FINISHED else (max(SET_PORTS - len(had), 0), sorted(ports - had))
        cap = CALL_PORTS if word == FINISHED else SET_PORTS
        if len(ports | had) > cap:
            notes.append({"entry": target, "why": f"{len(ports | had) - cap} more open ports fit nmap's {word} scripts than the cap of {cap} this rule set sets, so no rule looks at them; run the scripts on them by hand"})
        if set(left[:most]) - had:
            jobs.append({"rule": LOOK_RULE, "lane": "scout", "tool": "nmap-scripts", "profile": "look", "mode": word, "inputs": {"script_set": word, "ports": left[:most]}, "suffix": "",
                         "why": f"nmap named {_open(len(left[:most]))} its {word} scripts fit, and no finished run of them has looked there"})
    return jobs, notes
