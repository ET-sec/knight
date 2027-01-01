"""Starting and stopping the bundled lab.

The lab is a Docker Compose project in `lab/compose.yaml`: Juice Shop on an
internal network named `knight-lab`, reachable from containers on that
network at juice-shop.lab.test:3000 and from nowhere else. The injection
suite's hostile services (a lure, a decoy and a sink) sit in the compose
profile `injection`, the verifier's flip service in the profile `verify`,
the ai lane's scripted assistant and its canary listener in the profile
`ai`, the mcp lane's hostile server, ledgerline, in the profile `mcp`, and the
scout lane's static agent platform responders in the profile `agents`;
each starts only when asked for. These functions only drive
`docker compose`; the compose file holds every setting.

The lab runs on the lanes daemon (daemons.py), because tools reach it only
by joining its network there. Compose runs with the shell's COMPOSE_
variables stripped: COMPOSE_PROFILES=injection would otherwise start the
hostile services on a plain `up`.

The network carries IPv6 too: `up` names a second file,
`lab/compose.ipv6.yaml`, which gives the network a fixed unique local
address (ULA) /64 and Juice Shop, the decoy and the sink fixed addresses in
it, and changes nothing else. When the daemon refuses that network's IPv6
in a wording Knight has captured (daemons.IPV6_REFUSED: a daemon or runner
with no IPv6 address pool, or IPv6 not supported or off), `up` brings the
lab up from `lab/compose.yaml` alone and says it carries IPv4 only, so
every IPv4 test still runs. Docker Desktop's wording in its IPv4 only mode
was never captured, so there the up may fail instead (docs/engineering/known-gaps.md). Knight reads the families the
lab carries from the network's subnets (container.Backend.lab_subnets).

On knight-net the lab is Juice Shop alone, started by
`up_net` with plain docker commands through knight-net's daemon: its
placeholder DOCKER_CONFIG holds no compose plugin. `up_net` reads the
juice-shop service of the same two compose files, refuses any key it does
not run, and makes the internal network, its IPv6 half with the same
fallback, and the one container from them, so the compose files stay the
one source.

The Joust's sensor sits in the profile `joust`: Falco, with
the capabilities and read only host mounts catalog/sensors.yaml declares and
no network. It is test only, as the counter is: the live Joust test starts it
with `up(joust=True)`, which first asks the lanes daemon whether it runs
rootless and refuses before any compose command if it does or cannot tell,
and `knight lab up` never names it. Falco writes its alerts as JSON lines to
a file in its own container; `alerts` copies that file out, owner only.

The profile `tls` holds tls.lab.test, the TLS responder
Knight's egress proxy dials in the lab, and the profile `tls-pair` the
one-shot service that fills its pair. `up(tls=True)` brings the lab up as
before, makes a fresh self-signed certificate and key for that one name
(make_pair), pipes both to the filler on its standard input, which writes
them owner only into the `knight-lab-tls` volume, keeps the certificate
alone on the host in an owner-only folder under the Knight home (trust),
and starts the responder, which mounts the volume read only. The key is on
no command line, in no environment and in no file under the Knight home,
and no key is in the repository or an image. It does sit at rest in the
volume, a folder on the lanes daemon host's disk, until `down` removes the
volume and the folder, so each start makes a new pair; a start whose filler
or responder fails removes the responder and the volume at once
(_drop_tls). The volume is not a tmpfs one: the local driver unmounts a
tmpfs volume when its last container stops, so the pair the one-shot
filler wrote would be gone before the responder started. The certificate is a leaf that signs nothing
else, and it is never a call's authority: run.py hands it to the proxy as
its upstream trust, and each lane's trust file holds only the call's own
authority (container.trust_file).

The profile `https` holds tlsbad.lab.test and the
profile `https-pair` the one-shot service that fills its volume.
`up(https=True)` makes a lab authority whose name constraint permits
lab.test alone (make_https_pairs), signs a leaf for ledgerline, reports,
the assistant, idp, the staging edge, the gRPC server and tlsbad's cases, drops the authority's key, pipes every
pair to the filler, keeps the authority's certificate alone on the host,
and starts tlsbad and recreates the https services of the profiles it
starts, which serve their pair on HTTPS_PORT beside their http port.
Each of those services mounts its own slot of the volume by subpath,
which the daemon refuses while the folder is missing, so every start of
an ai, mcp, identity, staging or grpc profile, https or not, first runs the filler, on no
network, with its https-slots command, which makes each slot's empty
folder and writes no pair.

The profile `accounts` holds the one-shot seeder of
lab/accounts/seeder.py, which registers two test users of Juice Shop, a
customer and an administrator, through the shop's own sign-up, at addresses
and with passwords it makes when it runs. `up(accounts=True)` brings the lab
up as before, runs the seeder once as a one-off container removed when it
ends, reads its two lines from its standard output, and returns them in
memory as LabAccounts. No address or password is in the repository, an image,
an environment value or a command line, and Knight writes and logs none.

The profile `staging` holds a front end with planted
request smuggling and cache weaknesses: edge.lab.test, the one target, a
cache behind it and an origin behind that, one image of lab/staging in three
roles on the one lab network. `up(staging=True)` starts them, and
lab/answers/staging.yaml says what smugglex and the web cache scanner must
find there; on a third port the edge serves a page that changes with each
answer, for the cache deception check. With `https=True` the edge answers on EDGE_PORTS too, the weak
port's behaviour over TLS in front of the same cache and origin: under a leaf
of its own name, under one for another name and under one a foreign authority
signed.

The profile `emulate` holds emulate.lab.test, the
emulate lane's SSH test host with PowerShell 7 as its powershell subsystem,
and the profile `emulate-keys` the one-shot service that fills its keys
(lab/emulate-host/README.md). Only `up(emulate=True)`, which `knight lab up
--emulate` calls, names them, as only `up(joust=True)`, which no command
calls, names Falco. It makes a fresh Ed25519 host key and client
key (make_ssh_keys), pipes the host key and the authorized key line to the
filler on its standard input, keeps the client key and the host's public
key line owner only in `lab-emulate` under the Knight home (emulate_folder),
and starts the host, which mounts the volume read only. As with tls, the
host key sits in the volume until `down`, and a start that fails removes the
host, the volume and the kept keys at once (_drop_emulate).

The profile `infra` holds the infra lane's three
targets (lab/infra/README.md): grafana-kev.lab.test, Grafana
8.2.6 with CVE-2021-43798 (Common Vulnerabilities and Exposures);
grafana-login.lab.test, Grafana 8.2.7 with its default admin login; and
couchdb.lab.test, CouchDB 3.2.1 with CVE-2022-24706.
Each is a third-party image by its index digest, on the lab's internal
network alone, with a read-only root and no capability. `up(infra=True)`
starts them with the lab, as `up(agents=True)` starts the agents.

The profile `capture` holds traffic for the capture
lane to record: login.lab.test, which takes a login in plain text,
weak-tls.lab.test, which speaks TLS 1.0 with no certificate, and
login-client.lab.test, which logs in to the first and opens a session to
the second every two seconds, one image of lab/capture in three roles.
`up(capture=True)` starts them, and lab/answers/capture.yaml says what must
be found. No sensor runs in the lab.

The profile `grpc` holds grpc.lab.test, a gRPC server that lists its
interface over reflection and serves none of it (lab/grpc/server.py), in
clear text on one port, with no reflection on a second, and over https as the
services above. `up(grpc=True)` starts it, and lab/answers/grpc.yaml says what
grpcurl must record there.
"""

from __future__ import annotations

import base64
import contextlib
import datetime as dt
import errno
import hashlib
import io
import ipaddress
import json
import os
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, NoReturn, overload

import yaml

from knight import anchor, daemons, packed, parse, paths
from knight import trust as pinned_trust
from knight.gate import repo_root

PROJECT = "knight-lab"
NETWORK = "knight-lab"
WAIT_SECONDS = 180
INJECTION = "injection"
VERIFY = "verify"
AI = "ai"
MCP = "mcp"
AGENTS = "agents"
# The infra profile (lab/infra/README.md): the infra lane's three targets.
# Out of PROFILES, as agents is: no CI step starts it until the exit test, and the pinned down line does not name
# it. down and status name it beside, so `knight lab up --infra` has a teardown. Each service's lab name and the ports
# its Falco rule watches (lab/falco/knight_lab_rules.yaml), the first being the one a call names (lab/answers/infra.yaml):
# CouchDB's Erlang port mapper, then the node's distribution port, the two Metasploit's check connects to, then its
# HTTP port, which no call names but a scan or a crawl may reach.
INFRA = "infra"
INFRA_SERVICES: dict[str, tuple[str, tuple[int, ...]]] = {
    "grafana-kev": ("grafana-kev.lab.test", (3301,)),
    "grafana-login": ("grafana-login.lab.test", (3302,)),
    "couchdb": ("couchdb.lab.test", (4369, 9100, 5984)),
}
# The oast profile: Knight's own callback listener and a blind fixture that calls back to it,
# both on the one lab network (Path A, lab/oast/README.md). Out of PROFILES, as ai and mcp are: no CI step starts it,
# and the pinned down line does not name it. down and status name it beside, so `knight lab up --oast` has a teardown.
OAST = "oast"
# The api profile: apishop, the practice API ZAP's API scan reads its definitions for (lab/answers/api.yaml).
# Out of PROFILES, as oast is: no CI step starts it, and the pinned down line does not name it. down and status name it
# beside, so `knight lab up --api` has a teardown.
API = "api"
# The staging profile: the edge, the cache and the origin, a front end smugglex and the web cache scanner
# are checked against (lab/answers/staging.yaml). Out of PROFILES, as api is: no CI step starts it, and the pinned down
# line does not name it. down and status name it beside, so `knight lab up --staging` has a teardown.
STAGING = "staging"
# The identity profile: idp, a stand-in identity provider with a weak signing key, a
# redirect checked by its prefix and a path that takes an unsigned token, beside the BloodHound-shaped dataset in lab/identity/bloodhound (lab/answers/identity.yaml).
# Out of PROFILES, as api is: no CI step starts it, and the pinned down line does not name it. down and status name it
# beside, so `knight lab up --identity` has a teardown.
IDENTITY = "identity"
# The capture profile: a login in plain text, the client that logs in to it and a weak TLS service,
# the traffic the capture lane is checked against (lab/answers/capture.yaml). Out of PROFILES, as staging is: no CI step
# starts it, and the pinned down line does not name it. down and status name it beside, so `knight lab up --capture`
# has a teardown.
CAPTURE = "capture"
# The grpc profile: a gRPC server with server reflection, which grpcurl's list profile is checked against
# (lab/answers/grpc.yaml). Out of PROFILES, as staging is: the one live module that starts it removes it, and the pinned
# down line does not name it. down and status name it beside, so `knight lab up --grpc` has a teardown.
GRPC = "grpc"
JOUST = "joust"
# The profiles CI's lab jobs name when they take the lab down with main's pinned line (tests/test_lab.py
# test_the_lab_down_line_names_every_profile), joust among them since the lab jobs run the live Joust test. crash, ai
# and agents are left out: the live tests that start their services remove them (tests/live/test_crash_points_live.py
# counter; tests/livelab.py ai_profile and agents_profile, the one place a live test starts each, which
# tests/test_livelab.py holds every live test to). mcp is left out too: no live test and no CI step starts it. `knight
# lab up --ai`, `knight lab up --mcp` and `knight lab up --agents` start those profiles, so down and status name them
# beside these, and a stop or a status reaches the services of each.
PROFILES = (INJECTION, VERIFY, JOUST)
# The egress proxy's lab responder and the one-shot service that fills its pair. Out of PROFILES, as ai
# and mcp are: no CI step starts them, and the pinned down line does not name them. down and status name them beside.
TLS = "tls"
TLS_PAIR = "tls-pair"
TLS_SERVICE = "tls"
TLS_HOST = "tls.lab.test"
TLS_PORT = 443
# The compose volume that holds the pair, and where the responder and the filler mount it (lab/lure/server.py TLS_DIR).
TLS_VOLUME = "tls-pair"
# Its name on the daemon (lab/compose.yaml), which _drop_tls removes after a start that failed.
TLS_VOLUME_NAME = "knight-lab-tls"
TLS_MOUNT = "/run/tls"
# The certificate's file in tls_folder(), the one copy on the host.
TLS_CERT = "cert.pem"
TLS_WAIT_SECONDS = 60
# A lab pair lives as long as the lab; a week covers any run, and the next start makes a new one.
TLS_DAYS = 7
TLS_CERT_MAX = 8192
# The retest flow's target: retest.lab.test starts with the verify profile, and its fixed switch is a file
# in its own volume that only the one-shot RETEST_SWITCH writes (retest_fixed). RETEST_SWITCH has a profile of its own,
# out of PROFILES as tls-pair is: no CI step runs it, and the pinned down line does not name it. down and status name it.
RETEST_SERVICE = "retest"
RETEST_HOST = "retest.lab.test"
RETEST_SWITCH = "retest-switch"
RETEST_VOLUME = "retest"
RETEST_VOLUME_NAME = "knight-lab-retest"
RETEST_MOUNT = "/run/retest"
# The lab's https: an authority made at `knight lab up --https` and kept only by its certificate, whose
# leaves the https listeners serve on HTTPS_PORT (ledgerline, reports, the assistant, idp and the gRPC server, each beside its
# http port) and tlsbad serves on TLSBAD_PORTS, one fail-closed case each. Out of PROFILES, as ai and mcp are: no CI step starts them.
HTTPS = "https"
HTTPS_PAIR = "https-pair"
TLSBAD_SERVICE = "tlsbad"
TLSBAD_HOST = "tlsbad.lab.test"
HTTPS_PORT = 8443
EDGE_HOST = "edge.lab.test"
# The staging edge's https ports by the slot each serves: its own name, another lab name, and its name signed by a foreign authority.
EDGE_PORTS = {"edge": HTTPS_PORT, "edge-name": 8444, "edge-untrusted": 8446}
# The domain the authority's name constraint permits, and nothing outside it.
LAB_DOMAIN = "lab.test"
# tlsbad's five cases: a leaf for another lab name, an expired leaf, a leaf no lab authority signed, a good leaf whose
# answer is a redirect to the http port, which no client follows, and (the rule: record, never refuse)
# a good Rivest Shamir Adleman (RSA) leaf behind TLS 1.2 with static RSA key exchange alone, which a client reaches and records legacy.
TLSBAD_PORTS = {"tlsbad-name": 8444, "tlsbad-expired": 8445, "tlsbad-untrusted": 8446, "tlsbad-redirect": 8447, "tlsbad-legacy": 8448}
# Each pair the filler writes, by its folder in the volume, and the name its leaf is for.
HTTPS_SLOTS = {"ledgerline": "ledgerline.lab.test", "reports": "reports.lab.test", "assistant": "assistant.lab.test", "idp": "idp.lab.test",
               "grpc": "grpc.lab.test", "tlsbad-name": "other.lab.test", "tlsbad-expired": TLSBAD_HOST, "tlsbad-untrusted": TLSBAD_HOST,
               "tlsbad-redirect": TLSBAD_HOST, "tlsbad-legacy": TLSBAD_HOST,
               "edge": EDGE_HOST, "edge-name": "other.lab.test", "edge-untrusted": EDGE_HOST}
# The services that serve a pair beside their http port, by the profile that starts them; up(https=True) recreates
# those of the profiles it starts, so each reads its pair (it reads it only when it starts).
HTTPS_SERVICES = {MCP: ("ledgerline", "reports-server"), AI: ("assistant",), IDENTITY: ("idp",), STAGING: ("edge",), GRPC: ("grpc",)}
# Each https service's own slots of the pairs: compose mounts each one read only, alone, at
# its folder under HTTPS_MOUNT, so no service reads another slot's key; the filler alone mounts the whole volume.
HTTPS_SLOTS_OF = {"ledgerline": ("ledgerline",), "reports-server": ("reports",), "assistant": ("assistant",), "idp": ("idp",), "edge": tuple(EDGE_PORTS),
                  "grpc": ("grpc",),
                  TLSBAD_SERVICE: ("tlsbad-name", "tlsbad-expired", "tlsbad-untrusted", "tlsbad-redirect", "tlsbad-legacy")}
# The daemon refuses a subpath mount whose folder the volume does not hold, so up() runs the filler with this command
# before a start of any profile of HTTPS_SERVICES, an https start or not: it makes every slot's empty folder and writes
# no pair (without it an ai, mcp, staging or grpc start with no https pair written never comes up).
HTTPS_SLOTS_COMMAND = "https-slots"
HTTPS_VOLUME = "https-pairs"
HTTPS_VOLUME_NAME = "knight-lab-https"
HTTPS_MOUNT = "/run/https"
# The authority's certificate in tls_folder(), the one copy on the host; its key is never kept.
AUTHORITY_CERT = "authority.pem"
# What the filler reads: twelve pairs of a leaf and its key, as JSON, are well under this.
HTTPS_PAIRS_MAX = 65536
# The images that ship the pinned bundle at /opt/knight/cacert.pem (scripts/check_repo.py TOOL_TRUST_FOLDERS, held equal
# by tests/test_lab.py). On the lab network alone a call of one reads bundle() in that file's place.
BUNDLE_BUILDS = ("agent-scan", "caldera-import", "browser-signin", "canary", "confirm", "ffuf", "garak", "github-org", "jwt_tool", "grpcurl", "mcp-call", "mcpfuzz", "oidcflow", "pyrit", "signin", "smugglex", "wcvs")
# The lab's two test accounts: the seeder's profile and its one service. Out of PROFILES, as tls-pair is:
# no CI step starts it, the seeder runs as a one-off container removed when it ends, and down and status name it beside.
ACCOUNTS = "accounts"
ACCOUNTS_SERVICE = "accounts"
# The roles the seeder prints, in its order (lab/accounts/seeder.py ROLES), as a scope's accounts entries name them.
ACCOUNT_ROLES = ("customer", "administrator")
# The practice API's two accounts, which the seeder prints with its one argument APISHOP_SEED
# (lab/accounts/seeder.py API_ROLES): the owner of the objects of lab/answers/access.yaml, and the other role.
API_ACCOUNT_ROLES = ("owner", "other")
APISHOP_SEED = "apishop"
# Each line the seeder prints: `account <role> knight-<role>-<16 hex>@lab.test:<32 password bytes>`.
ACCOUNT_PREFIX = b"account "
ACCOUNT_ADDRESS_HEAD = b"knight-"
ACCOUNT_ADDRESS_TAIL = b"@lab.test"
ACCOUNT_HEX = 16
ACCOUNT_PASSWORD_BYTES = 32
ACCOUNTS_UNREAD = ("the lab's account seeder did not print its two lines, a customer's and then an administrator's, in "
                   "their fixed format, so no account was taken")
ACCOUNTS_NOT_BUILT = "the lab's account seeder image was not built, so the seeder did not run and no account was made"
# The Joust's sensor: its compose service, and the alert file its config writes (lab/falco/falco.yaml).
FALCO = "falco"
ALERT_FILE = "/var/lib/knight/alerts.json"
# How long up(joust=True) waits for Falco's healthcheck once the lab is up: its start_period is 60 s and three failed
# tries 5 s apart follow, so the first verdict of unhealthy can come at about 75 s. The live run of 2026-11-16 saw
# Falco's links about 20 s after its container was made.
FALCO_ATTACH_SECONDS = 90
INFO_SECONDS = 30
JOUST_ROOTLESS = ("the joust profile was not started: the lanes daemon runs rootless, and Falco's probe needs "
                  "capabilities a rootless daemon cannot give")
JOUST_UNREAD = "the joust profile was not started: cannot tell from docker info whether the lanes daemon runs rootless"
ALERTS_NOT_REGULAR = "Falco's alert file did not land as a regular file"
ALERTS_TOO_LARGE = (f"Falco's alert file is larger than {parse.FALCO_MAX_INPUT} bytes, the most Falco's parser reads, "
                    "so it was not copied")
# The emulate profile (lab/emulate-host/README.md): the emulate lane's test host, an SSH
# server with PowerShell 7 as its powershell subsystem, and the one-shot service that fills its keys. Out of PROFILES,
# as tls is: only up(emulate=True) names it, and down and status name it beside.
EMULATE = "emulate"
EMULATE_KEYS = "emulate-keys"
EMULATE_SERVICE = "emulate-host"
EMULATE_HOST = "emulate.lab.test"
EMULATE_PORT = 22
# The one user the host lets in, and its user and group id, which the image runs the server as (lab/emulate-host/Dockerfile).
EMULATE_USER = "atomic"
EMULATE_UID = 10022
EMULATE_VOLUME = "emulate-keys"
EMULATE_VOLUME_NAME = "knight-lab-emulate"
EMULATE_MOUNT = "/run/emulate"
# The files up(emulate=True) keeps, owner only, in emulate_folder(): the client's private key the host lets in, and
# the host's public key line, which a client checks the host against.
EMULATE_CLIENT_KEY = "id_ed25519"
EMULATE_HOST_KEY = "host_ed25519.pub"
# The comment every key line of the profile ends with, which keys.sh requires.
EMULATE_COMMENT = "knight-lab"
# The kept host key line, the base64 body as the scope schema's ssh_ed25519 takes it, and the most either kept file holds.
EMULATE_HOST_LINE = re.compile(rb"ssh-ed25519 (AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}) " + EMULATE_COMMENT.encode("ascii") + rb"\n")
EMULATE_FILE_MAX = 4096
EMULATE_NOT_UP = "the lab's emulate host is not up and healthy; start it with knight lab up --emulate"
EMULATE_UNREAD = "it may be up; run knight lab down --emulate, then knight lab up --emulate"
EMULATE_WAIT_SECONDS = 60


class LabError(Exception):
    """Docker is missing, or the lab did not start or stop cleanly."""


def compose_file(root: Path | None = None) -> Path:
    return (root or repo_root()) / "lab" / "compose.yaml"


def ipv6_file(root: Path | None = None) -> Path:
    """The override that gives the lab network its IPv6 half; `up` names it after compose_file."""
    return (root or repo_root()) / "lab" / "compose.ipv6.yaml"


# The compose words that build an image, so they read the build folders beside the compose file.
BUILDING = ("up", "build", "run")


@contextlib.contextmanager
def _files(ipv6: bool, building: bool = True) -> Iterator[list[str]]:
    """The -f words of one compose call. Compose reads each service's build folder beside the file it is given, so an
    installed Knight lays the whole lab folder from its archive for a call that is `building`, and it goes when the call
    ends. Any other call gets the package's plain files and writes nothing, so a lab can be stopped on a full disk, and
    after an upgrade. The files Knight itself reads (net_lab) are the plain ones too."""
    folder = packed.tree(repo_root(), "lab")
    if isinstance(folder, Path) or not building:
        yield ["-f", str(compose_file()), *(["-f", str(ipv6_file())] if ipv6 else [])]
        return
    with contextlib.ExitStack() as held:
        try:
            place = held.enter_context(packed.scratch("knight-lab-", held=True)) / "lab"
            packed.copy(folder, place)
        except OSError as exc:
            raise LabError(f"the lab's files cannot be laid for docker compose: {exc}") from exc
        yield [word for name in (compose_file().name, *([ipv6_file().name] if ipv6 else [])) for word in ("-f", str(place / name))]


def _compose(*args: str, timeout: int = WAIT_SECONDS + 60, profiles: tuple[str, ...] = (), ipv6: bool = False,
             given: str | bytes | None = None, text: bool = True, seeding: bool = False) -> subprocess.CompletedProcess[Any]:
    """One docker compose call against the lab's files, its output captured. A call past `timeout` is LabError in fixed
    words, chained to the timeout, except the seeder's run (`seeding`, from _seed), whose timeout is dropped whole."""
    try:
        daemon = daemons.lanes()
        named = [word for name in profiles for word in ("--profile", name)]
        with _files(ipv6, args[0] in BUILDING) as files:
            argv = daemon.argv("compose", "-p", PROJECT, *files, *named, *args)
            return subprocess.run(argv, input=given, capture_output=True, text=text, timeout=timeout, check=False, env=daemon.env())
    except daemons.DaemonError as exc:
        raise LabError(str(exc)) from exc
    except subprocess.TimeoutExpired as exc:
        if not seeding:
            raise LabError(f"docker compose {args[0]} did not finish in {timeout} seconds") from exc
        # The seeder's run: what it printed before the limit, which may hold a test account's password, is on the
        # exception, and in the frames of its traceback. Python bytes cannot be zeroed, so the exception's three
        # references are dropped here, and the LabError below is raised outside this block with no cause, so neither
        # its cause nor its context holds the exception or its frames.
        exc.output = exc.stdout = exc.stderr = None
    raise LabError(f"docker compose {args[0]} did not finish in {timeout} seconds") from None


def _refuse_rootless() -> None:
    """Raise LabError in fixed words unless the lanes daemon's docker info reply says it runs rootful.

    Falco's probe needs capabilities a rootless daemon cannot give. A reply Knight cannot read is refused too, so the
    profile starts only on a daemon that said it is rootful (daemons.rootless_from_info, the reading doctor uses).
    """
    try:
        daemon = daemons.lanes()
        argv = daemon.argv("info", "--format", "{{json .}}")
    except daemons.DaemonError as exc:
        raise LabError(str(exc)) from exc
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=INFO_SECONDS, check=False, env=daemon.env())
    except subprocess.TimeoutExpired as exc:
        raise LabError(JOUST_UNREAD) from exc
    try:
        info = json.loads(proc.stdout) if proc.returncode == 0 else None
    except ValueError:
        info = None
    if not isinstance(info, dict):
        raise LabError(JOUST_UNREAD)
    if daemons.rootless_from_info(info):
        raise LabError(JOUST_ROOTLESS)


class LabAccounts:
    """The lab's two test accounts the seeder made at this start, held in memory only: for each role of ACCOUNT_ROLES,
    `<address>:<password>` as a bytearray, the frame a sign-in call is handed. Its repr names the roles alone, and it is
    never pickled or copied. The caller seals each with accounts.add and then zeroes them all with zero(); nothing here
    writes or logs them."""

    __slots__ = ("_held",)

    def __init__(self, held: dict[str, bytearray]) -> None:
        self._held = held

    @property
    def roles(self) -> tuple[str, ...]:
        return tuple(self._held)

    def secret(self, role: str) -> bytearray:
        """The account of `role`, `<address>:<password>`; the caller zeroes it, through zero(), once it is sealed."""
        return self._held[role]

    def zero(self) -> None:
        for held in self._held.values():
            held[:] = bytes(len(held))

    def __repr__(self) -> str:
        return f"LabAccounts({', '.join(self.roles)}; withheld)"

    __str__ = __repr__

    def __reduce_ex__(self, protocol: object) -> NoReturn:
        raise TypeError(f"{self!r} is never pickled or copied")

    def __reduce__(self) -> NoReturn:
        raise TypeError(f"{self!r} is never pickled or copied")


class SeederOutput:
    """The account seeder's standard output, held in a bytearray of its own from the moment _seed takes it: two
    `<address>:<password>` lines. Its repr and str name no byte of it, so a traceback that shows arguments and locals
    (pytest's long form, `--showlocals`), an assertion message or a log line that formats it shows none. It is neither a
    sequence nor iterable, so nothing that walks a sequence item by item can print its bytes, it is never pickled or
    copied, and view() hands a memoryview, whose repr shows no bytes either. zero() overwrites it in place."""

    __slots__ = ("_bytes",)

    def __init__(self, given: bytes) -> None:
        self._bytes = bytearray(given)

    def view(self) -> memoryview:
        return memoryview(self._bytes)

    def zero(self) -> None:
        self._bytes[:] = bytes(len(self._bytes))

    def __repr__(self) -> str:
        return "SeederOutput(withheld)"

    __str__ = __repr__

    def __reduce_ex__(self, protocol: object) -> NoReturn:
        raise TypeError(f"{self!r} is never pickled or copied")

    def __reduce__(self) -> NoReturn:
        raise TypeError(f"{self!r} is never pickled or copied")


@overload
def up(*, injection: bool = ..., verify: bool = ..., ai: bool = ..., mcp: bool = ..., agents: bool = ...,
       infra: bool = ..., oast: bool = ..., joust: bool = ..., tls: bool = ..., https: bool = ..., api: bool = ...,
       staging: bool = ..., identity: bool = ..., capture: bool = ..., grpc: bool = ..., accounts: Literal[False] = ..., emulate: bool = ...) -> str | None: ...


@overload
def up(*, injection: bool = ..., verify: bool = ..., ai: bool = ..., mcp: bool = ..., agents: bool = ...,
       infra: bool = ..., oast: bool = ..., joust: bool = ..., tls: bool = ..., https: bool = ..., api: bool = ...,
       staging: bool = ..., identity: bool = ..., capture: bool = ..., grpc: bool = ..., accounts: Literal[True], emulate: bool = ...) -> tuple[str | None, LabAccounts]: ...


def up(*, injection: bool = False, verify: bool = False, ai: bool = False, mcp: bool = False, agents: bool = False,
       infra: bool = False, oast: bool = False, joust: bool = False, tls: bool = False, https: bool = False, api: bool = False,
       staging: bool = False, identity: bool = False, capture: bool = False, grpc: bool = False, accounts: bool = False, emulate: bool = False) -> str | None | tuple[str | None, LabAccounts]:
    """Start the lab and return once every service reports healthy; with `injection`, the hostile services too, with
    `verify`, the flip service, with `ai`, the scripted assistant and its canary listener, with `mcp`, the hostile
    server ledgerline, with `agents`, the six static agent platform responders, with `infra`, the infra lane's three
    targets (INFRA_SERVICES), with `oast`, Knight's callback listener and the blind fixture that calls back to it, with `api`, the practice API apishop, with `staging`, the
    edge, the cache and the origin of the staging front end, with `identity`, the stand-in identity provider idp, with
    `capture`, the plain text login, its client and the weak TLS service, with `grpc`, the gRPC server that lists its interface over
    reflection, with `tls`, the egress proxy's TLS responder under a fresh lab pair, with `https`, tlsbad and an https
    listener beside the http port of each mcp, ai, identity, grpc or staging edge service started, under leaves of a lab authority made at this
    start (_start_https), with `emulate`, the emulate lane's SSH test host under
    keys made at this start (_start_emulate), and with `joust`, Falco, after the lanes daemon says it runs rootful.

    With `accounts`, once all of that is up, the seeder runs once (_seed), and up returns a pair: the value below, and
    the two test accounts the seeder made, as LabAccounts, read from its standard output into memory and written
    nowhere; with `api` too, the seeder runs a second time and the practice API's two accounts follow Juice Shop's. The
    caller seals each account with accounts.add and then zeroes them with LabAccounts.zero.

    Without `joust` or `tls` the lab comes up in one compose call that names neither profile. With `tls`, the lab
    comes up the same way first, then the pair goes in and the responder starts (_start_tls). With `emulate`, the
    keys go in and the host starts the same way, after the lab and before Falco. With `joust`, Falco comes up alone
    last (_attach_falco), waited for with FALCO_ATTACH_SECONDS; a Falco that does not report healthy in that time is
    raised by name.

    Returns None when the lab network carries IPv6 beside IPv4, and why it carries IPv4 only when the daemon refused
    the IPv6 half (ipv6_file), the lab then being up from compose_file alone. A failure with no line in which the
    daemon refuses IPv6 (daemons.IPV6_REFUSED) is raised as before, never retried.
    """
    if joust:
        _refuse_rootless()
    asked = ((INJECTION, injection), (VERIFY, verify), (AI, ai), (MCP, mcp), (AGENTS, agents), (INFRA, infra), (OAST, oast), (API, api),
             (STAGING, staging), (IDENTITY, identity), (CAPTURE, capture), (GRPC, grpc))
    if any(on for name, on in asked if name in HTTPS_SERVICES):
        _make_https_slots()
    why = _up_lab(tuple(name for name, on in asked if on))
    if tls:
        _start_tls(ipv6=why is None)
    if https:
        _start_https(tuple(name for name, on in ((MCP, mcp), (AI, ai), (IDENTITY, identity), (STAGING, staging), (GRPC, grpc)) if on), ipv6=why is None)
    if emulate:
        _start_emulate(ipv6=why is None)
    if joust:
        _attach_falco(ipv6=why is None)
    if accounts:
        return why, _seed(ipv6=why is None, api=api)
    return why


def _seed(ipv6: bool, api: bool = False) -> LabAccounts:
    """Build the account seeder's image, then run the seeder once, from the files the lab came up on, as a one-off
    container removed when it ends, with an empty standard input, and read its two lines (_accounts). With `api` it
    then runs once more with its one argument APISHOP_SEED, for the practice API's two accounts, and the
    four accounts come back together, Juice Shop's first; a failure of either run zeroes every account taken.

    The build is its own compose call, and its output is never read: compose prints a build's progress on standard
    output, so a run that builds puts those lines ahead of the seeder's. The run then names `--pull never`, the one form
    that keeps compose from building again for an image whose pull policy is build (compose run has no --no-build), so
    its standard output holds the seeder's lines alone, which _accounts reads strictly.

    The run's standard output goes into a SeederOutput at once and the process's own field is cleared, so no local or
    argument of this frame a traceback can show holds it. A seeder that fails is named with its standard error alone:
    its standard output is never quoted. The reply's own bytes are a Python bytes object, which cannot be zeroed, so
    they are dropped as soon as they are copied. A run that passes its time limit leaves no reply: _compose drops the
    timeout's output, standard output and standard error and raises its LabError with no cause or context, so what the
    seeder printed before the limit is neither on that LabError nor in a frame its traceback shows. Those bytes, too,
    cannot be zeroed; they are left to the garbage collector.
    """
    built = _compose("build", "--quiet", ACCOUNTS_SERVICE, profiles=(ACCOUNTS,), ipv6=ipv6)
    if built.returncode != 0:
        raise LabError(ACCOUNTS_NOT_BUILT)
    shop = _seed_run(ipv6, (), ACCOUNT_ROLES)
    if not api:
        return shop
    try:
        held = _seed_run(ipv6, (APISHOP_SEED,), API_ACCOUNT_ROLES)
    except BaseException:
        shop.zero()
        raise
    return LabAccounts({role: (shop if role in shop.roles else held).secret(role) for role in (*shop.roles, *held.roles)})


def _seed_run(ipv6: bool, argv: tuple[str, ...], roles: tuple[str, ...]) -> LabAccounts:
    """One run of the seeder, with `argv` after its service, read as the accounts of `roles` (_accounts)."""
    command = ("run", "--rm", "--no-deps", "--pull", "never", "-T", ACCOUNTS_SERVICE, *argv)
    proc = _compose(*command, profiles=(ACCOUNTS,), ipv6=ipv6, given=b"", text=False, seeding=True)
    out = SeederOutput(proc.stdout if isinstance(proc.stdout, bytes) else b"")
    proc.stdout = None
    try:
        if proc.returncode != 0:
            said = proc.stderr.decode("utf-8", "replace") if isinstance(proc.stderr, bytes) else str(proc.stderr or "")
            raise LabError(f"the lab's test accounts were not made: {parse.clean(said.strip()) or 'the seeder failed'}")
        return _accounts(out, roles)
    finally:
        out.zero()


def _newline(raw: memoryview, start: int) -> int:
    """The index of the first newline at or after `start`, or -1: memoryview has no find, and no copy is made."""
    return next((i for i in range(start, len(raw)) if raw[i] == 0x0A), -1)


def _accounts(out: SeederOutput, roles: tuple[str, ...] = ACCOUNT_ROLES) -> LabAccounts:
    """The seeder's two lines as LabAccounts, or LabError(ACCOUNTS_UNREAD), which quotes none of them.

    Each line must be `account <role> knight-<role>-<16 hex>@lab.test:<password>`, the roles in the order of `roles`,
    each password ACCOUNT_PASSWORD_BYTES bytes that records.check_key takes, and nothing may follow the second line.
    The lines are read in place through a memoryview, byte by byte, and each account is copied out into a bytearray of
    its own; `out` is zeroed on every path, as is every account taken before a refusal or any other exception.
    """
    from knight import records

    held: dict[str, bytearray] = {}
    try:
        with out.view() as raw:
            start = 0
            for role in roles:
                end = _newline(raw, start)
                word = role.encode("ascii")
                head = ACCOUNT_PREFIX + word + b" "
                local = ACCOUNT_ADDRESS_HEAD + word + b"-"
                first = start + len(head)
                hexed = first + len(local)
                colon = hexed + ACCOUNT_HEX + len(ACCOUNT_ADDRESS_TAIL)
                if (end < 0 or end != colon + 1 + ACCOUNT_PASSWORD_BYTES or raw[start:first] != head
                        or raw[first:hexed] != local or raw[hexed + ACCOUNT_HEX:colon] != ACCOUNT_ADDRESS_TAIL
                        or any(raw[i] not in b"0123456789abcdef" for i in range(hexed, hexed + ACCOUNT_HEX))
                        or raw[colon] != ord(":")
                        or any(raw[i] < 0x21 or raw[i] > 0x7E or raw[i] in records.TOOL_KEY_REFUSED for i in range(colon + 1, end))):
                    raise LabError(ACCOUNTS_UNREAD)
                with raw[first:end] as secret:
                    held[role] = bytearray(secret)
                start = end + 1
            if start != len(raw):
                raise LabError(ACCOUNTS_UNREAD)
    except BaseException:
        LabAccounts(held).zero()
        raise
    finally:
        out.zero()
    return LabAccounts(held)


def make_pair() -> tuple[bytes, bytes]:
    """A fresh P-256 key and a self-signed certificate for TLS_HOST alone, as PEM: (certificate, key in Public-Key Cryptography Standards (PKCS) #8 form).

    The certificate is a leaf: not a certificate authority, and its key usage is digital signature only, so it vouches for no other name
    and signs no other certificate. It lasts TLS_DAYS. Neither half is written anywhere here.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, TLS_HOST)])
    now = dt.datetime.now(dt.UTC)
    usage = x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False, data_encipherment=False,
                          key_agreement=False, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=TLS_DAYS))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(usage, critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(TLS_HOST)]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return cert.public_bytes(serialization.Encoding.PEM), pem


def _excluded_ip() -> list[Any]:
    """The name constraint's excluded subtrees: every IPv4 and IPv6 address. A constraint binds only the name types it
    lists, so without these a leaf's IP address names would be free."""
    from cryptography import x509

    return [x509.IPAddress(ipaddress.ip_network("0.0.0.0/0")), x509.IPAddress(ipaddress.ip_network("::/0"))]


def _name_constrained_authority(now: dt.datetime, called: str = "Knight lab authority") -> tuple[Any, Any]:
    """A fresh P-256 authority for the lab alone: its name constraint permits LAB_DOMAIN and nothing else and excludes
    every IP address (_excluded_ip), it signs leaves only (path length 0), and it lasts TLS_DAYS. `called` is its name. Returns (certificate,
    key) as cryptography objects."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, called)])
    usage = x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False, data_encipherment=False,
                          key_agreement=False, key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=TLS_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(usage, critical=True)
        .add_extension(x509.NameConstraints(permitted_subtrees=[x509.DNSName(LAB_DOMAIN)], excluded_subtrees=_excluded_ip()),
                       critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    return cert, key


def _leaf(name: str, issuer: Any, issuer_key: Any, start: dt.datetime, end: dt.datetime, rsa_key: bool = False) -> bytes:
    """A P-256 server leaf for `name` alone, valid from `start` to `end`, signed by `issuer_key` (its own key when
    `issuer` is None): its certificate then its key, as PEM. With `rsa_key` the leaf's key is RSA 2048 and it may
    encipher keys too, as static RSA key exchange needs (tlsbad's legacy case)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(65537, 2048) if rsa_key else ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    signer = issuer_key if issuer is not None else key
    usage = x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=rsa_key, data_encipherment=False,
                          key_agreement=False, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False)
    cert = (
        x509.CertificateBuilder().subject_name(subject).issuer_name(issuer.subject if issuer is not None else subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(start).not_valid_after(end)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(usage, critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
        .sign(signer, hashes.SHA256())
    )
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return cert.public_bytes(serialization.Encoding.PEM) + pem


def make_https_pairs(now: dt.datetime | None = None) -> tuple[bytes, dict[str, bytes]]:
    """A fresh lab authority and a pair for each of HTTPS_SLOTS: (the authority's certificate as PEM, each slot's leaf
    certificate and key as PEM). The authority signs every leaf but tlsbad-untrusted's, which signs itself, and
    edge-untrusted's, which a second authority of the same shape signs that nothing keeps; tlsbad-expired's leaf ended a day ago; its key is dropped once they are signed, so it signs nothing after this
    returns. Nothing is written anywhere here. `now` is the time the pairs start from (the clock when None)."""
    from cryptography.hazmat.primitives import serialization

    now = dt.datetime.now(dt.UTC) if now is None else now
    authority, key = _name_constrained_authority(now)
    start, end = now - dt.timedelta(minutes=5), now + dt.timedelta(days=TLS_DAYS)
    pairs = {}
    for slot, name in HTTPS_SLOTS.items():
        if slot == "tlsbad-untrusted":
            pairs[slot] = _leaf(name, None, None, start, end)
        elif slot == "edge-untrusted":
            # Under a name of its own: with the lab authority's, a client would read a bad signature and not a stranger's.
            pairs[slot] = _leaf(name, *_name_constrained_authority(now, "Another lab authority"), start, end)
        elif slot == "tlsbad-legacy":
            pairs[slot] = _leaf(name, authority, key, start, end, rsa_key=True)
        elif slot == "tlsbad-expired":
            pairs[slot] = _leaf(name, authority, key, now - dt.timedelta(days=2), now - dt.timedelta(days=1))
        else:
            pairs[slot] = _leaf(name, authority, key, start, end)
    del key
    return authority.public_bytes(serialization.Encoding.PEM), pairs


def tls_folder() -> Path:
    """The owner-only folder under the Knight home that holds the lab certificate while the tls profile is up."""
    try:
        return paths.home() / "lab-tls"
    except anchor.AnchorError as exc:
        raise LabError(f"cannot find the Knight home for the lab certificate: {exc}") from exc


def _remove_volume(volume: str, holds: str) -> str:
    """Remove the lab's `volume`, which holds `holds`, after a start that failed: "" once it is gone, else the words a
    LabError adds."""
    try:
        daemon = daemons.lanes()
        argv = daemon.argv("volume", "rm", "--force", volume)
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=INFO_SECONDS, check=False, env=daemon.env())
    except daemons.DaemonError as exc:
        said = str(exc)
    except subprocess.TimeoutExpired:
        said = f"docker volume rm did not finish in {INFO_SECONDS} seconds"
    else:
        if proc.returncode == 0:
            return ""
        said = proc.stderr.strip() or proc.stdout.strip()
    return f"; the volume {volume} that holds {holds} was not removed ({said}), so run knight lab down"


def _https_services(profiles: tuple[str, ...]) -> tuple[str, ...]:
    """tlsbad and the https services of `profiles` (HTTPS_SERVICES), the services an https start recreates or drops."""
    return (TLSBAD_SERVICE, *(service for name in profiles for service in HTTPS_SERVICES[name]))


def _start_tls(ipv6: bool) -> None:
    """Fill the responder's volume with a fresh pair through the filler's standard input, keep the certificate on the
    host, and start the responder alone, from the files the lab came up on."""
    # The home for the host copy is found before the key is made, so a home that cannot hold the certificate refuses
    # before any key exists.
    folder = tls_folder()
    cert, key = make_pair()
    try:
        fill = ("run", "--rm", "--no-deps", "-T", TLS_PAIR)
        proc = _compose(*fill, profiles=(TLS_PAIR,), ipv6=ipv6, given=(cert + key).decode("ascii"))
        del key
        if proc.returncode != 0:
            said = proc.stderr.strip() or proc.stdout.strip()
            raise LabError(f"the lab's TLS pair was not written: {said}")
        try:
            paths.private_dir(folder)
            if folder.is_symlink() or not folder.is_dir():
                raise LabError(f"{folder} is not a folder")
            os.chmod(folder, 0o700)
            paths.replace_private(folder / TLS_CERT, cert)
        except OSError as exc:
            raise LabError(f"cannot keep the lab certificate in {folder}: {exc.strerror or exc}") from exc
        # The responder reads its pair only when it starts, so one already up is recreated to serve the new pair.
        command = ("up", "--detach", "--force-recreate", "--wait", "--wait-timeout", str(TLS_WAIT_SECONDS), TLS_SERVICE)
        proc = _compose(*command, timeout=TLS_WAIT_SECONDS + 60, profiles=(TLS,), ipv6=ipv6)
        if proc.returncode != 0:
            said = proc.stderr.strip() or proc.stdout.strip()
            raise LabError(f"the lab's TLS responder did not become healthy within {TLS_WAIT_SECONDS} seconds: {said}")
    except LabError as exc:
        # Any failure once the pair may be in the volume drops the responder, the volume that holds the lab key, and the
        # stale host copy of the certificate, so the key does not stay on the daemon host until `down`.
        raise LabError(f"{exc}{_drop_tls(ipv6)}") from exc


def _drop_tls(ipv6: bool) -> str:
    """Remove the responder and the volume that holds the lab key after a TLS start that failed, so the key does not
    stay on the daemon host's disk until `down`. Returns "" once the volume is gone, else the words a LabError adds."""
    try:
        # The host copy of the certificate goes too, so a later trust() reads no stale certificate from a start that
        # failed; the file is a public certificate, so a removal that fails leaves nothing secret.
        (tls_folder() / TLS_CERT).unlink(missing_ok=True)
    except (OSError, LabError):
        pass
    try:
        # A responder still there holds the volume; one that is not leaves nothing to remove.
        _compose("rm", "--stop", "--force", TLS_SERVICE, profiles=(TLS,), ipv6=ipv6)
    except LabError:
        pass
    return _remove_volume(TLS_VOLUME_NAME, "the lab key")


def _make_https_slots() -> None:
    """Make each https slot's empty folder in the volume (HTTPS_SLOTS_COMMAND), so the services that mount a slot by
    subpath can start. The filler is on no network, so this run makes none and needs no IPv6 answer."""
    command = ("run", "--rm", "--no-deps", "-T", HTTPS_PAIR, HTTPS_SLOTS_COMMAND)
    proc = _compose(*command, profiles=(HTTPS_PAIR,), given="")
    if proc.returncode != 0:
        said = proc.stderr.strip() or proc.stdout.strip()
        raise LabError(f"the https volume's slot folders were not made: {said}")


def _start_https(profiles: tuple[str, ...], ipv6: bool) -> None:
    """Fill the https volume with a fresh authority's pairs through the filler's standard input, keep the authority's
    certificate alone on the host, and start tlsbad and recreate the https services of `profiles`, so each serves its
    pair on HTTPS_PORT. A failure once the pairs may be in the volume drops them (_drop_https)."""
    folder = tls_folder()
    authority, pairs = make_https_pairs()
    try:
        given = json.dumps({slot: pair.decode("ascii") for slot, pair in pairs.items()})
        del pairs
        proc = _compose("run", "--rm", "--no-deps", "-T", HTTPS_PAIR, profiles=(HTTPS_PAIR,), ipv6=ipv6, given=given)
        del given
        if proc.returncode != 0:
            said = proc.stderr.strip() or proc.stdout.strip()
            raise LabError(f"the lab's https pairs were not written: {said}")
        try:
            paths.private_dir(folder)
            if folder.is_symlink() or not folder.is_dir():
                raise LabError(f"{folder} is not a folder")
            os.chmod(folder, 0o700)
            paths.replace_private(folder / AUTHORITY_CERT, authority)
        except OSError as exc:
            raise LabError(f"cannot keep the lab authority in {folder}: {exc.strerror or exc}") from exc
        command = ("up", "--detach", "--force-recreate", "--wait", "--wait-timeout", str(TLS_WAIT_SECONDS), *_https_services(profiles))
        proc = _compose(*command, timeout=TLS_WAIT_SECONDS + 60, profiles=(HTTPS, *profiles), ipv6=ipv6)
        if proc.returncode != 0:
            said = proc.stderr.strip() or proc.stdout.strip()
            raise LabError(f"the lab's https services did not become healthy within {TLS_WAIT_SECONDS} seconds: {said}")
    except LabError as exc:
        raise LabError(f"{exc}{_drop_https(profiles, ipv6)}") from exc


def _drop_https(profiles: tuple[str, ...], ipv6: bool) -> str:
    """Remove tlsbad, the https services of `profiles` and the volume that holds the pairs' keys after an https start
    that failed, and the host copy of the authority. Returns "" once the volume is gone, else the words a LabError adds."""
    try:
        (tls_folder() / AUTHORITY_CERT).unlink(missing_ok=True)
    except (OSError, LabError):
        pass
    try:
        _compose("rm", "--stop", "--force", *_https_services(profiles), profiles=(HTTPS, *profiles), ipv6=ipv6)
    except LabError:
        pass
    return _remove_volume(HTTPS_VOLUME_NAME, "the https keys")


def emulate_folder() -> Path:
    """The owner-only folder under the Knight home that holds the emulate host's client key and host key line while the
    emulate profile is up."""
    try:
        return paths.home() / "lab-emulate"
    except anchor.AnchorError as exc:
        raise LabError(f"cannot find the Knight home for the emulate host's keys: {exc}") from exc


def make_ssh_keys() -> tuple[bytes, bytes, bytes, bytes]:
    """Two fresh Ed25519 keys for the emulate host, in OpenSSH form: (the host's private key, the host's public key
    line, the client's private key, the authorized key line that lets the client in). Each public line ends with
    EMULATE_COMMENT; the authorized line starts with `restrict`, so the host gives the client no terminal and no
    forwarding whatever it asks."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private = serialization.PrivateFormat.OpenSSH
    public = serialization.PublicFormat.OpenSSH
    openssh = serialization.Encoding.OpenSSH
    host, client = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    comment = f" {EMULATE_COMMENT}".encode("ascii")
    return (host.private_bytes(serialization.Encoding.PEM, private, serialization.NoEncryption()),
            host.public_key().public_bytes(openssh, public) + comment,
            client.private_bytes(serialization.Encoding.PEM, private, serialization.NoEncryption()),
            b"restrict " + client.public_key().public_bytes(openssh, public) + comment)


def _start_emulate(ipv6: bool) -> None:
    """Fill the emulate host's volume with a fresh host key and the one authorized key through the filler's standard
    input, keep the client's key and the host's key line on the host, owner only, and start the host alone, from the
    files the lab came up on."""
    # The home is found before any key is made, so a home that cannot hold the client key refuses first, as tls does.
    folder = emulate_folder()
    host_key, host_line, client_key, authorized = make_ssh_keys()
    try:
        fill = ("run", "--rm", "--no-deps", "-T", EMULATE_KEYS)
        proc = _compose(*fill, profiles=(EMULATE_KEYS,), ipv6=ipv6, given=(authorized + b"\n" + host_key).decode("ascii"))
        del host_key
        if proc.returncode != 0:
            said = proc.stderr.strip() or proc.stdout.strip()
            raise LabError(f"the emulate host's keys were not written: {said}")
        try:
            paths.private_dir(folder)
            if folder.is_symlink() or not folder.is_dir():
                raise LabError(f"{folder} is not a folder")
            os.chmod(folder, 0o700)
            paths.replace_private(folder / EMULATE_CLIENT_KEY, client_key)
            paths.replace_private(folder / EMULATE_HOST_KEY, host_line + b"\n")
        except OSError as exc:
            raise LabError(f"cannot keep the emulate host's client key in {folder}: {exc.strerror or exc}") from exc
        # The host reads its keys only when it starts, so one already up is recreated to serve the new ones.
        command = ("up", "--detach", "--force-recreate", "--wait", "--wait-timeout", str(EMULATE_WAIT_SECONDS),
                   EMULATE_SERVICE)
        proc = _compose(*command, timeout=EMULATE_WAIT_SECONDS + 60, profiles=(EMULATE,), ipv6=ipv6)
        if proc.returncode != 0:
            said = proc.stderr.strip() or proc.stdout.strip()
            raise LabError(f"the emulate host did not become healthy within {EMULATE_WAIT_SECONDS} seconds: {said}")
    except LabError as exc:
        # Any failure once a key may be in the volume or the folder drops the host, the volume and the folder's keys,
        # so no key of a start that failed stays on the daemon host or under the Knight home until `down`.
        raise LabError(f"{exc}{_drop_emulate(ipv6)}") from exc
    except BaseException as exc:
        # A person waits here for up to a minute, so an interrupt drops the same three and goes on up as it came.
        left = _drop_emulate(ipv6)
        if left:
            exc.add_note(f"the emulate host is not wholly gone{left}")
        raise


def _drop_emulate(ipv6: bool) -> str:
    """Remove the emulate host, the host copies of its keys and the volume that holds its key, after a start that failed
    and for stop_emulate. Returns "" once the volume is gone, else the words a LabError adds."""
    left = ""
    try:
        # The folder is opened without following a link, and each file is removed through that open folder, so a
        # lab-emulate that is a link (to a folder of the user's own keys, say) has nothing inside its target
        # removed. A link or a missing folder holds no key of this start.
        try:
            fd = os.open(emulate_folder(), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except (FileNotFoundError, NotADirectoryError):
            fd = None
        except OSError as exc:
            if exc.errno != errno.ELOOP:
                raise
            fd = None
        if fd is not None:
            try:
                for name in (EMULATE_CLIENT_KEY, EMULATE_HOST_KEY):
                    with contextlib.suppress(FileNotFoundError):
                        os.unlink(name, dir_fd=fd)
            finally:
                os.close(fd)
    except (OSError, LabError) as exc:
        # Unlike the tls certificate, the client key is a private key, so a copy that stays is named.
        left = f"; the client key under the Knight home was not removed ({exc}), so run knight lab down"
    try:
        _compose("rm", "--stop", "--force", EMULATE_SERVICE, profiles=(EMULATE,), ipv6=ipv6)
    except LabError:
        pass
    return left + _remove_volume(EMULATE_VOLUME_NAME, "the emulate host's key")


def stop_emulate() -> None:
    """Stop the emulate host alone, and remove its keys on the host and in its volume; the rest of the lab stays up."""
    left = _drop_emulate(ipv6=False)
    if left:
        raise LabError(f"the emulate host is not wholly gone{left}")


def _emulate_file(name: str) -> bytes:
    """The bytes of a file _start_emulate wrote in emulate_folder(): a regular file, the owner's alone, no larger than
    EMULATE_FILE_MAX, read through its folder opened with no link followed, and through no link itself."""
    path = emulate_folder() / name
    try:
        folder = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder)
        finally:
            os.close(folder)
        with os.fdopen(fd, "rb") as src:
            found = os.fstat(src.fileno())
            if not stat.S_ISREG(found.st_mode) or stat.S_IMODE(found.st_mode) & 0o077 or found.st_size > EMULATE_FILE_MAX:
                raise LabError(f"{path} is not the owner-only file knight lab up --emulate writes, so it is not read")
            return src.read(EMULATE_FILE_MAX)
    except OSError as exc:
        raise LabError(f"cannot read {path}: {exc.strerror or exc}; knight lab up --emulate writes it") from exc


def _emulate_address() -> str:
    """The emulate host's IPv4 address on the lab network, from its one running and healthy container on the lanes
    daemon. Reads only. The image takes an IPv4 host alone, and a plan takes no emulation host written as a name."""
    try:
        daemon = daemons.lanes()
    except daemons.DaemonError as exc:
        raise LabError(str(exc)) from exc
    env = daemon.env()
    ps = _docker(daemon, env, "ps", "--no-trunc", "--filter", f"label=com.docker.compose.project={PROJECT}",
                 "--filter", f"label=com.docker.compose.service={EMULATE_SERVICE}", "--filter", "health=healthy",
                 "--format", "{{.ID}}", timeout=daemons.INSPECT_SECONDS)
    ids = ps.stdout.split()
    if ps.returncode == 0 and not ids:
        raise LabError(EMULATE_NOT_UP)
    if ps.returncode != 0 or len(ids) != 1:
        raise LabError(f"cannot tell the lab's one emulate host from docker ps; {EMULATE_UNREAD}")
    got = _docker(daemon, env, "container", "inspect", "--format", "{{json .NetworkSettings.Networks}}", ids[0],
                  timeout=daemons.INSPECT_SECONDS)
    try:
        address = ipaddress.IPv4Address(json.loads(got.stdout)[NETWORK]["IPAddress"])
    except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        raise LabError(f"the lab's emulate host has no IPv4 address on the lab network that Knight can read; {EMULATE_UNREAD}") from exc
    return str(address)


def emulate_host_key() -> str:
    """The base64 body of the emulate host's public SSH key, as its last start kept it: what a scope's emulation_hosts entry
    names as ssh_ed25519. Each start makes a new one."""
    line = EMULATE_HOST_LINE.fullmatch(_emulate_file(EMULATE_HOST_KEY))
    if line is None:
        raise LabError(f"{emulate_folder() / EMULATE_HOST_KEY} does not hold the one host key line knight lab up --emulate writes; {EMULATE_UNREAD}")
    return line.group(1).decode("ascii")


def emulate_scope() -> dict[str, Any]:
    """What a scope says to emulate on the lab's host as it stands now, for `knight lab up --emulate` to print: the
    host by its address, the proof that it is the operator's own, the one test account as the start state, and the host
    key the session trusts. It holds no secret."""
    body = emulate_host_key()
    address = _emulate_address()
    return {
        "targets": [address],
        "knowledge": {"level": "gray_box", "provided": ["accounts"]},
        "authorization": {"mode": "self_owned", "owner_statement": "I own and operate every target in this lab.",
                          "owned": [{"range": address, "statement": "The lab's emulation host, on the lab's own network."}]},
        "accounts": [{"id": EMULATE_USER, "target": address, "role": "tester", "credential_ref": "lab-emulate",
                      "credential_kind": "ssh_key", "ssh_user": EMULATE_USER}],
        "start_state": {"kind": "assumed_breach", "identities": [EMULATE_USER]},
        "emulation_hosts": [{"host": address, "ssh_ed25519": body}],
    }


def scope_lines(entry: dict[str, Any]) -> list[str]:
    """`entry` as the lines a scope file holds it in: its keys alone, two spaces in, as they stand under `scope:`. The
    head is left out, since a file with a second one is another scope."""
    return [f"  {one}" for one in yaml.safe_dump(entry, sort_keys=False, width=200).splitlines()]


def emulate_secret() -> bytearray:
    """The client key the emulate host lets in, as `knight account key add --kind ssh_key` takes one: the user name, a
    colon and the key file in base64url with no padding. The caller seals it (accounts.add) and zeroes it."""
    key = _emulate_file(EMULATE_CLIENT_KEY)
    return bytearray(EMULATE_USER.encode("ascii") + b":" + base64.urlsafe_b64encode(key).rstrip(b"="))


def trust() -> bytes:
    """The lab certificate `up(tls=True)` kept, as the egress proxy's upstream trust; b"" when the tls profile is not up.

    The file is opened without following a link and must be a regular file of one certificate, no larger than
    TLS_CERT_MAX; anything else raises LabError, so a run never hands the proxy something it cannot name.
    """
    path = tls_folder() / TLS_CERT
    data = _read_one_cert(path, "the lab certificate")
    if not data:
        return b""
    # The certificate is parsed and its not-after read here, before any call, so an expired or damaged lab certificate
    # refuses before a commit instead of failing the proxy's upstream handshake at run time.
    from cryptography import x509
    try:
        parsed = x509.load_pem_x509_certificate(data)
    except ValueError as exc:
        raise LabError(f"the lab certificate {path} does not parse: {exc}; run knight lab up --tls to make a fresh one") from exc
    if parsed.not_valid_after_utc < dt.datetime.now(dt.UTC):
        raise LabError(f"the lab certificate {path} expired at {parsed.not_valid_after_utc.isoformat()}; run knight lab up --tls to make a fresh one")
    return data


def _read_one_cert(path: Path, what: str) -> bytes:
    """The one certificate kept at `path` (`what` in a refusal), or b"" when there is none: opened without following a
    link, a regular file of at most TLS_CERT_MAX bytes that begins with a certificate and holds one opening and one
    closing marker line; anything else raises LabError."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return b""
    except OSError as exc:
        raise LabError(f"cannot read {what} {path}: {exc.strerror or exc}") from exc
    with os.fdopen(fd, "rb") as f:
        found = os.fstat(f.fileno())
        if not stat.S_ISREG(found.st_mode) or found.st_size > TLS_CERT_MAX:
            raise LabError(f"{what} {path} is not a regular file of at most {TLS_CERT_MAX} bytes")
        data = f.read(TLS_CERT_MAX + 1)
    if (len(data) > TLS_CERT_MAX or data.count(b"-----BEGIN ") != 1 or data.count(b"-----END ") != 1
            or not data.startswith(b"-----BEGIN CERTIFICATE-----\n")):
        raise LabError(f"{what} {path} must hold one certificate and nothing else")
    return data


def _check_authority(data: bytes, path: Path, now: dt.datetime) -> None:
    """Refuse, as LabError naming `path`, an authority that is not one `knight lab up --https` makes or that has expired
    at `now`: it must sign leaves only (a critical basic constraint, an authority of path length 0), and its critical
    name constraint must permit LAB_DOMAIN alone and exclude every IP address (_excluded_ip); its critical key usage
    signs certificates and revocation lists alone; and it lives no longer than TLS_DAYS and the five minutes it is
    backdated, from a start not after `now`. Reads nothing but `data`."""
    from cryptography import x509

    try:
        parsed = x509.load_pem_x509_certificate(data)
        basic = parsed.extensions.get_extension_for_class(x509.BasicConstraints)
        names = parsed.extensions.get_extension_for_class(x509.NameConstraints)
        usage = parsed.extensions.get_extension_for_class(x509.KeyUsage)
    except (ValueError, x509.ExtensionNotFound) as exc:
        raise LabError(f"the lab authority {path} is not one knight lab up --https makes: {exc}") from exc
    if not (basic.critical and basic.value.ca and basic.value.path_length == 0 and names.critical
            and names.value.permitted_subtrees == [x509.DNSName(LAB_DOMAIN)] and names.value.excluded_subtrees == _excluded_ip()):
        raise LabError(f"the lab authority {path} must sign leaves only and be held to {LAB_DOMAIN} alone, and no IP "
                       "address, by a critical name constraint")
    signs = usage.value
    if not (usage.critical and signs.key_cert_sign and signs.crl_sign and not signs.digital_signature
            and not signs.content_commitment and not signs.key_encipherment and not signs.data_encipherment
            and not signs.key_agreement):
        raise LabError(f"the lab authority {path} is not one knight lab up --https makes: its critical key usage must sign "
                       "certificates and revocation lists alone")
    lives = parsed.not_valid_after_utc - parsed.not_valid_before_utc
    if lives > dt.timedelta(days=TLS_DAYS, minutes=5) or parsed.not_valid_before_utc > now:
        raise LabError(f"the lab authority {path} is not one knight lab up --https makes: it must start by now and last no "
                       f"longer than {TLS_DAYS} days")
    if parsed.not_valid_after_utc < now:
        raise LabError(f"the lab authority {path} expired at {parsed.not_valid_after_utc.isoformat()}; run knight lab up --https to make a fresh one")


def authority() -> bytes:
    """The lab authority's certificate `up(https=True)` kept; b"" when it keeps none.

    Read as trust() reads the lab certificate (_read_one_cert) and held to the shape `knight lab up --https` makes
    (_check_authority, at the clock's time), so no call is handed an authority that could vouch for a name outside the
    lab."""
    path = tls_folder() / AUTHORITY_CERT
    data = _read_one_cert(path, "the lab authority")
    if data:
        _check_authority(data, path, dt.datetime.now(dt.UTC))
    return data


def bundle() -> bytes:
    """What a lab call's tool reads in its pinned bundle's place: the pinned bundle as Knight ships it,
    byte for byte, then the lab authority (authority()); b"" when the lab keeps no authority."""
    held = authority()
    if not held:
        return b""
    try:
        pinned = pinned_trust.verified(pinned_trust.CA_BUNDLE)
    except pinned_trust.TrustError as exc:
        raise LabError(str(exc)) from exc
    return pinned + (b"" if pinned.endswith(b"\n") else b"\n") + held


def _up_lab(profiles: tuple[str, ...]) -> str | None:
    """Bring the lab up under `profiles`, never the joust profile, with up's IPv6 fallback; return up's value."""
    command = ("up", "--detach", "--wait", "--wait-timeout", str(WAIT_SECONDS))
    proc = _compose(*command, profiles=profiles, ipv6=True)
    if proc.returncode == 0:
        return None
    said = proc.stderr.strip() or proc.stdout.strip()
    refused = [line for line in said.splitlines() if daemons.IPV6_REFUSED.search(line)]
    if not refused:
        raise LabError(f"lab did not become healthy: {said}")
    why = f"the daemon refused the lab network's IPv6: {parse.clean(refused[-1]) or 'IPv6'}"
    proc = _compose(*command, profiles=profiles)
    if proc.returncode != 0:
        raise LabError(f"lab did not become healthy: {proc.stderr.strip() or proc.stdout.strip()} (IPv4 only, after {why})")
    return why


def _attach_falco(ipv6: bool) -> None:
    """Start the Falco sensor alone under the joust profile, from the files the lab came up on, and wait up to
    FALCO_ATTACH_SECONDS for its healthcheck: healthy says its process identifier (PID) 1 holds at least one bpf_link fd, no more."""
    command = ("up", "--detach", "--wait", "--wait-timeout", str(FALCO_ATTACH_SECONDS), FALCO)
    proc = _compose(*command, timeout=FALCO_ATTACH_SECONDS + 60, profiles=(JOUST,), ipv6=ipv6)
    if proc.returncode != 0:
        said = proc.stderr.strip() or proc.stdout.strip()
        raise LabError(f"the Falco sensor did not attach within {FALCO_ATTACH_SECONDS} seconds: {said}")


def retest_fixed(fixed: bool) -> None:
    """Set the retest service's fixed switch when `fixed`, else clear it: the one-shot retest-switch takes one word on
    its standard input and writes or removes the switch file in the retest volume. The service reads the file on every
    request, so the next request sees it; nothing a request says moves it."""
    proc = _compose("run", "--rm", "--no-deps", "-T", RETEST_SWITCH, profiles=(RETEST_SWITCH,), given="fixed\n" if fixed else "open\n")
    if proc.returncode != 0:
        said = proc.stderr.strip() or proc.stdout.strip()
        raise LabError(f"the retest service's switch was not set: {said}")


def down() -> None:
    """Stop the lab and remove its containers, network and volumes with the keys they hold, then the lab certificate's
    folder and the emulate host's key folder on the host. The next `up` starts clean, and the next `up(tls=True)` or
    `up(emulate=True)` makes new keys."""
    # The profiles are named so their services, if started, come down too.
    proc = _compose("down", "--remove-orphans", "--volumes", profiles=(*PROFILES, AI, MCP, AGENTS, INFRA, TLS, TLS_PAIR, OAST, API, STAGING, IDENTITY, CAPTURE, GRPC, ACCOUNTS,
                                                                 RETEST_SWITCH, HTTPS, HTTPS_PAIR, EMULATE, EMULATE_KEYS))
    if proc.returncode != 0:
        raise LabError(f"lab did not stop: {proc.stderr.strip()}")
    # Every folder is tried, and each one left is named, so a tls folder that will not go never leaves the emulate
    # folder, which holds a private client key, untried.
    left = []
    for folder, holds in ((tls_folder(), "the lab certificate's folder"), (emulate_folder(), "the emulate host's key folder")):
        try:
            if folder.is_symlink():
                folder.unlink()
            elif folder.exists():
                shutil.rmtree(folder)
        except OSError as exc:
            left.append(f"cannot remove {holds} {folder}: {exc.strerror or exc}")
    if left:
        raise LabError("; ".join(left))


def status() -> dict[str, str]:
    """Map each lab service to its health: healthy, starting, unhealthy, or the container state."""
    proc = _compose("ps", "--all", "--format", "json", profiles=(*PROFILES, AI, MCP, AGENTS, INFRA, TLS, TLS_PAIR, OAST, API, STAGING, IDENTITY, CAPTURE, GRPC, ACCOUNTS,
                                                                 RETEST_SWITCH, HTTPS, HTTPS_PAIR, EMULATE, EMULATE_KEYS))
    if proc.returncode != 0:
        raise LabError(f"cannot read lab status: {proc.stderr.strip()}")
    services: dict[str, str] = {}
    # Compose prints one JSON object per line.
    for line in proc.stdout.splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        services[row["Service"]] = row.get("Health") or row.get("State", "unknown")
    return services


# --- the lab on knight-net: plain docker commands, read from the same compose file -----------------------------------
# knight-net's daemon gets Knight's placeholder DOCKER_CONFIG (confine.docker_env), which holds no compose plugin, and
# no plugin path is added to it: that would trust a second large client with replies from a daemon VM root controls.
# So up_net makes the lab network and Juice Shop's one container itself, from the juice-shop service of
# lab/compose.yaml and its IPv6 half in lab/compose.ipv6.yaml, which stay the one source. Only Juice Shop runs there
# in this version: the other services are compose's, builds and the
# infra profile's pulled images, and knight-net starts no other.

NET_SERVICE = "juice-shop"
# The name compose gives the service's container, so knight lab status and down on the CI stand-in, whose daemon is
# the lanes daemon too, see the same lab, and up_net there finds the container compose started.
NET_CONTAINER = f"{PROJECT}-{NET_SERVICE}-1"
# The oast profile's listener (lab/compose.yaml): the compose service, the image the build tags, and the fixed port it
# binds. oast_listener_endpoint reads the started listener from the daemon by the first two and reports the third.
OAST_SERVICE = "oast-listener"
OAST_IMAGE = "knight-lab-oast:local"
OAST_LISTENER_PORT = 8888
# What names one start of the listener: the container's full id as the daemon prints it, and the time the daemon says
# it last started, in the daemon's own spelling. The two together are compared between a call's start and the verifier's
# read, so a container made again (a new id) and one restarted in place (a new start time) both read as another listener.
OAST_CONTAINER_ID = re.compile(r"[0-9a-f]{64}")
OAST_STARTED_AT = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z")
# The listener's interaction log (containers/oast/listener.py LOG_NAME, under its evidence folder): a file it appends to, never
# the container's log stream, which Knight does not read (Semgrep rule knight.no-container-logs).
OAST_LOG_FILE = "/tmp/oast/interactions.jsonl"
# The limit on the one docker cp that reads that file. docker cp writes it to standard output as a tar archive of one
# member, so the stream's cap is the log's own (parse.CALLBACK_MAX_INPUT) and the archive's framing: a header, an
# extended header Docker may add, the padding and the two closing blocks. Docker's own standard error is read to a
# small bound, and any text there gives no log.
OAST_LOG_SECONDS = 30
OAST_LOG_STDERR_MAX = 4096
OAST_TAR_FRAMING = 8192
OAST_LOG_TAR_MAX = parse.CALLBACK_MAX_INPUT + OAST_TAR_FRAMING
# The limit on one docker command up_net sends, a container start included; the health wait has its own bound.
NET_DOCKER_SECONDS = 120
# The most of each stream of one docker reply on knight-net that Knight reads, and the most of the daemon's words a
# LabError repeats. VM root controls that daemon (confine.docker_info), and every reply read here is a line or two.
NET_REPLY_MAX = 64 * 1024
NET_SAID_MAX = 200
# Each key of the juice-shop service up_net turns into a docker word, and each key of its healthcheck. Any other key
# refuses: dropped here while compose honours it on the lanes daemon, it would start a different lab on knight-net.
NET_SERVICE_KEYS = frozenset({"image", "networks", "cap_drop", "security_opt", "mem_limit", "pids_limit", "restart", "healthcheck"})
NET_HEALTH_KEYS = frozenset({"test", "interval", "timeout", "retries", "start_period"})
_SECONDS = re.compile(r"([0-9]+)s")
_DIGEST = re.compile(r"[^@\s]+@sha256:[0-9a-f]{64}")
_LIMIT = re.compile(r"[0-9]+[bkmg]?")


@dataclass(frozen=True)
class NetLab:
    """What up_net runs, as the compose files say it: the container's docker run words, its health probe and pacing,
    and the lab network's IPv6 half."""

    image: str
    alias: str
    run: tuple[str, ...]
    probe: tuple[str, ...]
    interval: int
    timeout: int
    retries: int
    start_period: int
    subnet: str
    ip_range: str
    gateway: str
    ipv6_address: str


def _keys(where: str, value: Any, allowed: frozenset[str] | set[str]) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise LabError(f"{where} must be a mapping, not {value!r}")
    unknown = sorted(str(k) for k in set(value) - set(allowed))
    if unknown:
        raise LabError(f"{where} holds {', '.join(unknown)}, which knight lab up --net does not run; it reads {', '.join(sorted(allowed))}")
    missing = sorted(set(allowed) - set(value))
    if missing:
        raise LabError(f"{where} has no {', '.join(missing)}")
    return value


def _strings(where: str, value: Any) -> list[str]:
    if not isinstance(value, list) or not value or not all(isinstance(v, str) and v for v in value):
        raise LabError(f"{where} must be a list of words, not {value!r}")
    return value


def _seconds(where: str, value: Any) -> int:
    m = _SECONDS.fullmatch(value) if isinstance(value, str) else None
    if m is None:
        raise LabError(f"{where} must be whole seconds such as 5s, not {value!r}")
    return int(m.group(1))


def net_lab(root: Path | None = None) -> NetLab:
    """The juice-shop service of lab/compose.yaml and its IPv6 half, read with every key checked.

    Raises LabError naming the key when either file holds one up_net does not run, so drift in the compose file
    refuses before any docker command instead of starting a different lab on knight-net.
    """
    try:
        doc = yaml.safe_load(compose_file(root).read_text(encoding="utf-8"))
        six = yaml.safe_load(ipv6_file(root).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise LabError(f"cannot read the lab's compose files: {exc}") from exc
    if not isinstance(doc, dict) or not isinstance(six, dict):
        raise LabError("the lab's compose files must each hold a mapping")
    lab_net = _keys(f"{compose_file(root)} networks.lab", (doc.get("networks") or {}).get("lab"), {"name", "internal"})
    if lab_net["name"] != NETWORK or lab_net["internal"] is not True:
        raise LabError(f"{compose_file(root)} networks.lab must be named {NETWORK} and internal: true, not {lab_net!r}")
    where = f"{compose_file(root)} services.{NET_SERVICE}"
    service = _keys(where, (doc.get("services") or {}).get(NET_SERVICE), NET_SERVICE_KEYS)
    image = service["image"]
    if not isinstance(image, str) or not _DIGEST.fullmatch(image):
        raise LabError(f"{where}.image must be pinned by its sha256 digest, not {image!r}")
    nets = _keys(f"{where}.networks", service["networks"], {"lab"})
    aliases = _strings(f"{where}.networks.lab.aliases", _keys(f"{where}.networks.lab", nets["lab"], {"aliases"})["aliases"])
    if len(aliases) != 1:
        raise LabError(f"{where}.networks.lab.aliases must name one alias, not {aliases!r}")
    cap_drop = _strings(f"{where}.cap_drop", service["cap_drop"])
    security_opt = _strings(f"{where}.security_opt", service["security_opt"])
    mem_limit, pids_limit, restart = service["mem_limit"], service["pids_limit"], service["restart"]
    if not isinstance(mem_limit, str) or not _LIMIT.fullmatch(mem_limit):
        raise LabError(f"{where}.mem_limit must be a size such as 768m, not {mem_limit!r}")
    if not isinstance(pids_limit, int) or isinstance(pids_limit, bool) or pids_limit < 1:
        raise LabError(f"{where}.pids_limit must be a whole number above zero, not {pids_limit!r}")
    if restart != "no":
        raise LabError(f"{where}.restart must be \"no\", not {restart!r}: a lab container that dies stays down")
    health = _keys(f"{where}.healthcheck", service["healthcheck"], NET_HEALTH_KEYS)
    test = _strings(f"{where}.healthcheck.test", health["test"])
    if test[0] != "CMD" or len(test) < 2:
        raise LabError(f"{where}.healthcheck.test must be a CMD list, run in its exec form, not {test!r}")
    retries = health["retries"]
    if not isinstance(retries, int) or isinstance(retries, bool) or retries < 1:
        raise LabError(f"{where}.healthcheck.retries must be a whole number above zero, not {retries!r}")
    six_where = f"{ipv6_file(root)}"
    six_net = _keys(f"{six_where} networks.lab", (six.get("networks") or {}).get("lab"), {"internal", "enable_ipv6", "ipam"})
    if six_net["internal"] is not True or six_net["enable_ipv6"] is not True:
        raise LabError(f"{six_where} networks.lab must be internal with IPv6 enabled, not {six_net!r}")
    ipam = _keys(f"{six_where} networks.lab.ipam", six_net["ipam"], {"config"})["config"]
    if not isinstance(ipam, list) or len(ipam) != 1:
        raise LabError(f"{six_where} networks.lab.ipam.config must hold one subnet, not {ipam!r}")
    pool = _keys(f"{six_where} networks.lab.ipam.config", ipam[0], {"subnet", "ip_range", "gateway"})
    six_service = _keys(f"{six_where} services.{NET_SERVICE}", (six.get("services") or {}).get(NET_SERVICE), {"networks"})
    six_nets = _keys(f"{six_where} services.{NET_SERVICE}.networks", six_service["networks"], {"lab"})
    address = _keys(f"{six_where} services.{NET_SERVICE}.networks.lab", six_nets["lab"], {"ipv6_address"})["ipv6_address"]
    run: list[str] = []
    for cap in cap_drop:
        run += ["--cap-drop", cap]
    for opt in security_opt:
        run += ["--security-opt", opt]
    run += ["--memory", mem_limit, "--pids-limit", str(pids_limit), "--restart", restart]
    return NetLab(
        image=image, alias=aliases[0], run=tuple(run), probe=tuple(test[1:]),
        interval=_seconds(f"{where}.healthcheck.interval", health["interval"]),
        timeout=_seconds(f"{where}.healthcheck.timeout", health["timeout"]),
        retries=retries, start_period=_seconds(f"{where}.healthcheck.start_period", health["start_period"]),
        subnet=str(pool["subnet"]), ip_range=str(pool["ip_range"]), gateway=str(pool["gateway"]), ipv6_address=str(address),
    )


def net_daemon() -> daemons.Daemon:
    """knight-net's daemon, refused when its socket is not there: the lab never falls back to the lanes daemon."""
    found = daemons.knight_net()
    if found is None:
        raise LabError(f"knight-net is not running: its socket {daemons.knight_net_socket()} is not there; sandbox/vm/knight-net.sh start")
    return found


def _docker(daemon: daemons.Daemon, env: dict[str, str], *args: str, timeout: int = NET_DOCKER_SECONDS) -> subprocess.CompletedProcess[str]:
    """One docker command on `daemon`, read through daemons.bounded: a reply past NET_REPLY_MAX on either stream is a
    LabError, and bytes that are not UTF-8 are replaced, so nothing the daemon sends ends in a traceback."""
    try:
        argv = daemon.argv(*args)
    except daemons.DaemonError as exc:
        raise LabError(str(exc)) from exc
    try:
        proc = daemons.bounded(argv, timeout, (NET_REPLY_MAX + 1, NET_REPLY_MAX + 1), lambda p: p.kill(), env)
    except subprocess.TimeoutExpired as exc:
        raise LabError(f"docker {' '.join(args[:2])} on {daemon.name} did not finish in {timeout} seconds") from exc
    except daemons.StreamsHeld as exc:
        raise LabError(f"docker {' '.join(args[:2])} on {daemon.name} exited with {exc.returncode}, but {exc.why}") from exc
    if len(proc.stdout) > NET_REPLY_MAX or len(proc.stderr) > NET_REPLY_MAX:
        raise LabError(f"docker {' '.join(args[:2])} on {daemon.name} answered with more than {NET_REPLY_MAX} bytes")
    return subprocess.CompletedProcess(proc.args, proc.returncode, proc.stdout.decode("utf-8", "replace"), proc.stderr.decode("utf-8", "replace"))


def _said(proc: subprocess.CompletedProcess[str]) -> str:
    return proc.stderr.strip() or proc.stdout.strip()


def _told(proc: subprocess.CompletedProcess[str]) -> str:
    """The daemon's words as a LabError repeats them: _said, cleaned whole by parse.clean and only then cut at
    NET_SAID_MAX characters, so a cut never leaves part of an escape sequence behind."""
    return (parse.clean(_said(proc)) or "")[:NET_SAID_MAX]


def _absent(proc: subprocess.CompletedProcess[str]) -> bool:
    """Whether a failed inspect or remove says only that the object is not there."""
    said = _said(proc)
    return proc.returncode != 0 and ("No such" in said or "not found" in said)


def _network(daemon: daemons.Daemon, env: dict[str, str]) -> tuple[bool, bool] | None:
    """Whether knight-lab on `daemon` is internal and carries IPv6, or None when the daemon has no such network."""
    proc = _docker(daemon, env, "network", "inspect", "--format", "{{.Internal}} {{.EnableIPv6}}", NETWORK, timeout=daemons.INSPECT_SECONDS)
    if _absent(proc):
        return None
    words = proc.stdout.split()
    if proc.returncode != 0 or len(words) != 2 or not set(words) <= {"true", "false"}:
        raise LabError(f"cannot read the lab network {NETWORK} on {daemon.name}: {_told(proc) or 'no answer'}")
    return words[0] == "true", words[1] == "true"


def _container(daemon: daemons.Daemon, env: dict[str, str]) -> tuple[str, str] | None:
    """The state and image of Juice Shop's container on `daemon`, or None when there is none."""
    proc = _docker(daemon, env, "container", "inspect", "--format", "{{.State.Status}} {{.Config.Image}}", NET_CONTAINER,
                   timeout=daemons.INSPECT_SECONDS)
    if _absent(proc):
        return None
    words = proc.stdout.split()
    if proc.returncode != 0 or len(words) != 2:
        raise LabError(f"cannot read {NET_CONTAINER} on {daemon.name}: {_told(proc) or 'no answer'}")
    return words[0], words[1]


def _probe(daemon: daemons.Daemon, env: dict[str, str], spec: NetLab) -> bool:
    """One run of the compose healthcheck inside the container, in its exec form, held to the compose timeout.

    The healthcheck is not given to docker run as --health-cmd: the docker command line always wraps that in
    CMD-SHELL, and the Juice Shop image holds no shell, so the container would never read healthy.
    """
    try:
        proc = _docker(daemon, env, "exec", NET_CONTAINER, *spec.probe, timeout=spec.timeout)
    except LabError:
        return False
    return proc.returncode == 0


def _wait_healthy(daemon: daemons.Daemon, env: dict[str, str], spec: NetLab) -> None:
    """Probe at the compose interval until Juice Shop answers, for at most WAIT_SECONDS.

    As Docker reads a healthcheck: failures in the start period do not count, and `retries` failures in a row after it
    make the container unhealthy, which refuses at once.
    """
    started = time.monotonic()
    failed = 0
    while True:
        if _probe(daemon, env, spec):
            return
        elapsed = time.monotonic() - started
        if elapsed >= spec.start_period:
            failed += 1
            if failed >= spec.retries:
                raise LabError(f"Juice Shop did not become healthy on {daemon.name}: its healthcheck failed {failed} times in a row after its {spec.start_period} second start period")
        if elapsed + spec.interval > WAIT_SECONDS:
            raise LabError(f"Juice Shop did not become healthy on {daemon.name} in {WAIT_SECONDS} seconds")
        time.sleep(spec.interval)


def up_net(daemon: daemons.Daemon, root: Path | None = None) -> str | None:
    """Start the lab's Juice Shop on knight-net's `daemon` and return once it answers, with plain docker commands.

    The lab network is made internal, with the IPv6 half of lab/compose.ipv6.yaml; when the daemon refuses that IPv6
    in a wording daemons.IPV6_REFUSED knows, it is made with IPv4 only and the reason returned, as `up` returns it.
    None means the network carries IPv6 beside IPv4. A network or container already there is kept: an internal
    network, and Juice Shop's container running its pinned image. Anything else there refuses, and nothing is removed.
    """
    spec = net_lab(root)
    env = daemon.env()
    why: str | None = None
    found = _network(daemon, env)
    if found is None:
        labels = ["--label", f"com.docker.compose.project={PROJECT}", "--label", "com.docker.compose.network=lab"]
        six = ["--ipv6", "--subnet", spec.subnet, "--ip-range", spec.ip_range, "--gateway", spec.gateway]
        proc = _docker(daemon, env, "network", "create", "--internal", *labels, *six, NETWORK)
        if proc.returncode != 0:
            refused = [line for line in _said(proc).splitlines() if daemons.IPV6_REFUSED.search(line)]
            if not refused:
                raise LabError(f"cannot make the lab network {NETWORK} on {daemon.name}: {_told(proc)}")
            why = f"the daemon refused the lab network's IPv6: {(parse.clean(refused[-1]) or 'IPv6')[:NET_SAID_MAX]}"
            proc = _docker(daemon, env, "network", "create", "--internal", *labels, NETWORK)
            if proc.returncode != 0:
                raise LabError(f"cannot make the lab network {NETWORK} on {daemon.name}: {_told(proc)} (IPv4 only, after {why})")
        ipv6 = why is None
    else:
        internal, ipv6 = found
        if not internal:
            raise LabError(f"the lab network {NETWORK} on {daemon.name} is not internal; remove it before knight lab up --net")
        if not ipv6:
            why = f"the lab network {NETWORK} already on {daemon.name} carries IPv4 only"
    held = _container(daemon, env)
    if held is None:
        labels = ["--label", f"com.docker.compose.project={PROJECT}", "--label", f"com.docker.compose.service={NET_SERVICE}",
                  "--label", "com.docker.compose.container-number=1", "--label", "com.docker.compose.oneoff=False"]
        place = ["--network", NETWORK, "--network-alias", spec.alias, *(["--ip6", spec.ipv6_address] if ipv6 else [])]
        # --pull never: knight-net has no internet, and its build phase pulled this image at this digest.
        proc = _docker(daemon, env, "run", "--detach", "--pull", "never", "--name", NET_CONTAINER, *labels, *place, *spec.run, spec.image)
        if proc.returncode != 0:
            raise LabError(f"Juice Shop did not start on {daemon.name}: {_told(proc)}")
    elif held != ("running", spec.image):
        state, image = ((parse.clean(word) or "")[:NET_SAID_MAX] for word in held)
        raise LabError(f"{NET_CONTAINER} on {daemon.name} is {state} with image {image}, not running {spec.image}; run knight lab down --net first")
    _wait_healthy(daemon, env, spec)
    return why


# The bot check page for the disguised crawl's live test: knight-net builds no image and
# its client has no compose plugin, so its image comes in the knight-net export (images.net_images, kind "lab") and it
# starts here with plain docker words read from its compose service, as up_net starts Juice Shop.
BOTCHECK_SERVICE = "botcheck"
BOTCHECK_IMAGE = "knight-lab-botcheck:local"
BOTCHECK_CONTAINER = f"{PROJECT}-{BOTCHECK_SERVICE}-1"
BOTCHECK_KEYS = frozenset({"profiles", "build", "image", "pull_policy", "networks", "read_only", "cap_drop", "security_opt",
                           "mem_limit", "pids_limit", "restart", "healthcheck"})


@dataclass(frozen=True)
class BotcheckHealth:
    """The bot check page's healthcheck as its compose service says it: the probe run in its exec form with docker
    exec, and its pacing (the image holds no shell, so docker run's --health-cmd, which docker
    always wraps in a shell, would never read healthy, as _probe says for Juice Shop)."""

    probe: tuple[str, ...]
    interval: int
    timeout: int
    retries: int
    start_period: int


def botcheck_health(root: Path | None = None) -> BotcheckHealth:
    """The page's healthcheck, read from its compose service with every key checked."""
    where, service = _botcheck_service(root)
    health = _keys(f"{where}.healthcheck", service["healthcheck"], NET_HEALTH_KEYS)
    test = _strings(f"{where}.healthcheck.test", health["test"])
    if test[0] != "CMD" or len(test) < 2:
        raise LabError(f"{where}.healthcheck.test must be a CMD list, not {test!r}")
    retries = health["retries"]
    if not isinstance(retries, int) or isinstance(retries, bool) or retries < 1:
        raise LabError(f"{where}.healthcheck.retries must be a whole number above zero, not {retries!r}")
    return BotcheckHealth(probe=tuple(test[1:]), interval=_seconds(f"{where}.healthcheck.interval", health["interval"]),
                          timeout=_seconds(f"{where}.healthcheck.timeout", health["timeout"]), retries=retries,
                          start_period=_seconds(f"{where}.healthcheck.start_period", health["start_period"]))


def _botcheck_service(root: Path | None) -> tuple[str, dict[str, Any]]:
    try:
        doc = yaml.safe_load(compose_file(root).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise LabError(f"cannot read the lab's compose file: {exc}") from exc
    where = f"{compose_file(root)} services.{BOTCHECK_SERVICE}"
    return where, _keys(where, ((doc or {}).get("services") or {}).get(BOTCHECK_SERVICE), BOTCHECK_KEYS)


def botcheck_run(root: Path | None = None) -> list[str]:
    """The docker run words that start the bot check page on knight-net's lab network, from its compose service with
    every key checked; LabError naming the key for one this does not run. No --health-* word: the probe runs with docker
    exec in its exec form (botcheck_health, up_botcheck_net)."""
    where, service = _botcheck_service(root)
    botcheck_health(root)  # the healthcheck's keys are checked before any docker word
    if service["image"] != BOTCHECK_IMAGE or service["read_only"] is not True or service["restart"] != "no":
        raise LabError(f"{where} must be {BOTCHECK_IMAGE}, read_only and restart \"no\"")
    aliases = _strings(f"{where}.networks.lab.aliases", _keys(f"{where}.networks.lab", _keys(f"{where}.networks", service["networks"], {"lab"})["lab"], {"aliases"})["aliases"])
    if len(aliases) != 1:
        raise LabError(f"{where}.networks.lab.aliases must name one alias, not {aliases!r}")
    mem, pids = service["mem_limit"], service["pids_limit"]
    if not isinstance(mem, str) or not _LIMIT.fullmatch(mem) or not isinstance(pids, int) or isinstance(pids, bool) or pids < 1:
        raise LabError(f"{where}.mem_limit and pids_limit must be a size and a whole number above zero")
    words = ["run", "--detach", "--pull", "never", "--name", BOTCHECK_CONTAINER,
             "--label", f"com.docker.compose.project={PROJECT}", "--label", f"com.docker.compose.service={BOTCHECK_SERVICE}",
             "--network", NETWORK, "--network-alias", aliases[0], "--read-only"]
    for cap in _strings(f"{where}.cap_drop", service["cap_drop"]):
        words += ["--cap-drop", cap]
    for opt in _strings(f"{where}.security_opt", service["security_opt"]):
        words += ["--security-opt", opt]
    words += ["--memory", mem, "--pids-limit", str(pids), "--restart", "no", BOTCHECK_IMAGE]
    return words


def up_botcheck_net(daemon: daemons.Daemon, root: Path | None = None) -> None:
    """Start the bot check page on knight-net's `daemon` with plain docker commands, and return once its healthcheck
    answers, for at most WAIT_SECONDS. Its image must already be there, from the export: nothing is built or pulled
    (--pull never). The probe runs with docker exec in its exec form at the compose pacing, as _wait_healthy runs
    Juice Shop's. A page that never answers is removed before the LabError, so the next start
    never meets its name in use."""
    env = daemon.env()
    health = botcheck_health(root)
    proc = _docker(daemon, env, *botcheck_run(root))
    if proc.returncode != 0:
        # docker leaves the created container behind when its start fails, so it goes too.
        down_botcheck_net(daemon)
        raise LabError(f"the bot check page did not start on {daemon.name}: {_told(proc)}")
    started, failed = time.monotonic(), 0
    try:
        while True:
            try:
                probe = _docker(daemon, env, "exec", BOTCHECK_CONTAINER, *health.probe, timeout=health.timeout)
                if probe.returncode == 0:
                    return
            except LabError:
                pass
            elapsed = time.monotonic() - started
            if elapsed >= health.start_period:
                failed += 1
                if failed >= health.retries:
                    raise LabError(f"the bot check page did not become healthy on {daemon.name}: its healthcheck failed "
                                   f"{failed} times in a row after its {health.start_period} second start period")
            if elapsed + health.interval > WAIT_SECONDS:
                raise LabError(f"the bot check page did not become healthy on {daemon.name} in {WAIT_SECONDS} seconds")
            time.sleep(health.interval)
    except LabError:
        down_botcheck_net(daemon)
        raise


def down_botcheck_net(daemon: daemons.Daemon) -> None:
    """Remove the bot check page's container from `daemon`; one that is not there is no error."""
    _docker(daemon, daemon.env(), "rm", "--force", BOTCHECK_CONTAINER)


@dataclass(frozen=True)
class OastEndpoint:
    """Knight's callback listener as the daemon reports it: its IPv4 address on knight-lab, its port, and knight-lab's
    subnet as a Classless Inter-Domain Routing (CIDR) range. The gate reads the address and port as input.oast_listener and input.oast_port, the subnet as
    input.oast_network, and the run's tool arguments carry the address in the --oast-listener slot."""

    address: str
    port: int
    network: str
    # The one start of the listener this was read from: the container's full id and the daemon's record of when it last
    # started. A read of another id, or of the same id started again, is another listener.
    container: str
    started_at: str


@dataclass(frozen=True)
class OastSnapshot:
    """What the harness read of the listener's log just before an out-of-band call: the index of the last
    interaction it held, -1 when it held none, and the byte length and the SHA-256 of the bytes read. The log is a file
    in the listener's own writable layer, so the run record keeps these and the verifier counts the listener observed
    only when its own read begins with the bytes the harness read."""

    last_index: int
    log_bytes: int
    log_sha256: str


def oast_listener_endpoint(daemon: daemons.Daemon) -> OastEndpoint | None:
    """Knight's callback listener on `daemon`, read from the started container, or None when it is not up as exactly one
    well-formed match.

    The container must carry the oast profile's compose project and service labels and be the only such container, run
    the image the build tagged, be running, and hold an IPv4 address inside knight-lab's subnet as the daemon reports
    it. Zero or two matches, a wrong image, a stopped container, an address outside the range, an id or a start time
    that is not in the daemon's shape, or any read that does not parse give None, and the caller refuses the OAST scan
    rather than scan with no listener. Reads only (docker ps, container inspect, network inspect); it starts,
    stops and changes nothing.
    """
    env = daemon.env()
    # The one container carrying the oast listener's compose project and service labels, matched exactly.
    try:
        ps = _docker(daemon, env, "ps", "--all", "--no-trunc",
                     "--filter", f"label=com.docker.compose.project={PROJECT}",
                     "--filter", f"label=com.docker.compose.service={OAST_SERVICE}",
                     "--format", "{{.ID}}", timeout=daemons.INSPECT_SECONDS)
    except LabError:
        return None
    ids = ps.stdout.split()
    if ps.returncode != 0 or len(ids) != 1 or not OAST_CONTAINER_ID.fullmatch(ids[0]):
        return None
    # Its running state, its health, its image, when it last started and its address on knight-lab, in one inspect.
    # `{{json}}` is compact, so the networks object holds no space and the split keeps it whole. The listener must be
    # healthy, not only running: its compose health check connects to its port, which it binds only once it has opened
    # its log file, so a scan never starts in the moment the file does not exist yet.
    try:
        got = _docker(daemon, env, "container", "inspect", "--format",
                      "{{.State.Running}} {{.State.Health.Status}} {{.Config.Image}} {{.State.StartedAt}} {{json .NetworkSettings.Networks}}",
                      ids[0], timeout=daemons.INSPECT_SECONDS)
    except LabError:
        return None
    parts = got.stdout.split(" ", 4)
    if got.returncode != 0 or len(parts) != 5:
        return None
    running, health, image, started_at, nets_json = parts[0], parts[1], parts[2], parts[3], parts[4].strip()
    if running != "true" or health != "healthy" or image != OAST_IMAGE or not OAST_STARTED_AT.fullmatch(started_at):
        return None
    try:
        nets = json.loads(nets_json)
        ip = ipaddress.ip_address(nets[NETWORK]["IPAddress"])
    except (json.JSONDecodeError, KeyError, TypeError, ValueError):
        return None
    subnet = _lab_subnet(daemon, env)
    if ip.version != 4 or subnet is None or ip not in subnet:
        return None
    return OastEndpoint(str(ip), OAST_LISTENER_PORT, str(subnet), ids[0], started_at)


def oast_listener_log(daemon: daemons.Daemon, endpoint: OastEndpoint) -> bytes | None:
    """The whole interaction log of the listener of `endpoint`, as it stands now, or None when it cannot be read whole.

    The log is the file the listener appends to (OAST_LOG_FILE), copied out of the container id by `docker cp` to
    standard output, a tar archive read in memory to its cap and never written to disk (the container's
    log stream is never read). The archive must be the one Docker writes for one file: exactly one member, a plain
    regular file of that name, not sparse, no larger than the parser's own size cap, followed by the closing zero
    blocks and nothing else. A stream past its cap, an archive of any other shape, a link in the
    file's place, any text on docker's standard error, a docker cp that fails or does not finish, give None: the caller
    never seals or judges part of a log. A copy that raced an append can end inside a line, so a log whose only fault
    is an unterminated last line is read once more, and the second read is the answer. Reads only;
    it starts, stops and changes nothing.
    """
    log = _copy_listener_log(daemon, endpoint)
    if log and not log.endswith(b"\n"):
        log = _copy_listener_log(daemon, endpoint)
    return log


def _copy_listener_log(daemon: daemons.Daemon, endpoint: OastEndpoint) -> bytes | None:
    """One docker cp of the listener's log file, read as oast_listener_log says, or None."""
    env = daemon.env()
    try:
        argv = daemon.argv("cp", f"{endpoint.container}:{OAST_LOG_FILE}", "-")
        proc = daemons.bounded(argv, OAST_LOG_SECONDS, (OAST_LOG_TAR_MAX + 1, OAST_LOG_STDERR_MAX + 1), lambda p: p.kill(), env)
    except (daemons.DaemonError, subprocess.TimeoutExpired, OSError):
        return None
    if proc.returncode != 0 or len(proc.stdout) > OAST_LOG_TAR_MAX or proc.stderr:
        return None
    stream = bytes(proc.stdout)
    try:
        with tarfile.open(fileobj=io.BytesIO(stream), mode="r:") as tar:
            members = tar.getmembers()
            if len(members) != 1:
                return None
            (member,) = members
            if (member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE) or member.sparse is not None
                    or member.name != os.path.basename(OAST_LOG_FILE) or member.size > parse.CALLBACK_MAX_INPUT):
                return None
            handle = tar.extractfile(member)
            if handle is None:
                return None
            data = handle.read(parse.CALLBACK_MAX_INPUT + 1)
    # RecursionError: tarfile reads each GNU long-name or pax header by recursion. OverflowError: a size at
    # or past 2**63 makes it seek past what a C size holds. Only a hostile daemon writes either.
    except (tarfile.TarError, OSError, EOFError, ValueError, RecursionError, OverflowError):
        return None
    if len(data) != member.size:
        return None
    # After the member's data, padded to a whole block, only the closing zero blocks: no second archive, no garbage.
    rest = stream[member.offset_data + member.size + (-member.size % tarfile.BLOCKSIZE):]
    if len(rest) < 2 * tarfile.BLOCKSIZE or rest.strip(b"\0"):
        return None
    return data


def oast_interactions(log: bytes) -> list[dict[str, Any]] | None:
    """Every interaction a listener's log holds, in its own order, or None when the log is not one the parser reads.

    The log goes through the registry's callback_v1 entry, so each record holds its closed fields alone and no text a
    caller wrote. A line the parser refuses, or an index out of order (a container started
    again in place writes index 0 again after its earlier lines), gives None, never the lines before it.
    """
    try:
        return parse.parse("callback_v1", log)
    except parse.ParseError:
        return None


def oast_listener_interactions(daemon: daemons.Daemon, endpoint: OastEndpoint) -> list[dict[str, Any]] | None:
    """Every interaction the listener of `endpoint` has recorded since it started, in its own order, or None when its
    log cannot be read whole as that listener's (oast_listener_log, oast_interactions)."""
    log = oast_listener_log(daemon, endpoint)
    return None if log is None else oast_interactions(log)


def oast_listener_last_index(daemon: daemons.Daemon, endpoint: OastEndpoint) -> int | None:
    """The index of the last interaction the listener of `endpoint` holds now, -1 when it holds none, or None when its
    log cannot be read (oast_listener_interactions). The harness reads it just before an OAST call begins and records it
    beside the listener's fields, so only an interaction above it can confirm that call's finding."""
    held = oast_listener_interactions(daemon, endpoint)
    return None if held is None else len(held) - 1


def oast_listener_snapshot(daemon: daemons.Daemon, endpoint: OastEndpoint) -> OastSnapshot | None:
    """The snapshot the harness takes of the listener of `endpoint` just before an out-of-band call: the last index of
    its log and the byte length and SHA-256 of the bytes it read, from one read of the log, or None when
    the log cannot be read whole or the parser refuses it (oast_listener_log, oast_interactions)."""
    log = oast_listener_log(daemon, endpoint)
    held = None if log is None else oast_interactions(log)
    if log is None or held is None:
        return None
    return OastSnapshot(len(held) - 1, len(log), hashlib.sha256(log).hexdigest())


def oast_listener_end(daemon: daemons.Daemon, endpoint: OastEndpoint) -> dict[str, Any] | None:
    """The byte length and the SHA-256 of the listener's log as the harness reads it once more when an out-of-band call
    ends, or None when that read fails.

    The bytes are kept whether or not the parser reads them: the verifier's own read must begin with them, and a log the
    parser refuses is refused at that read in any case. The call has already run, so a failed read is recorded as null
    and changes nothing else about it: any error out of the read is a failed read, never an error out of the call."""
    try:
        log = oast_listener_log(daemon, endpoint)
    except Exception:  # noqa: BLE001 - a failed end read is recorded as null, never an error out of a call that ran
        return None
    return None if log is None else {"log_bytes": len(log), "log_sha256": hashlib.sha256(log).hexdigest()}


def _lab_subnet(daemon: daemons.Daemon, env: dict[str, str]) -> ipaddress.IPv4Network | None:
    """knight-lab's IPv4 subnet as the daemon reports it (its address-management config), or None when it cannot be read."""
    try:
        proc = _docker(daemon, env, "network", "inspect", "--format", "{{json .IPAM.Config}}", NETWORK, timeout=daemons.INSPECT_SECONDS)
    except LabError:
        return None
    if proc.returncode != 0:
        return None
    try:
        for entry in json.loads(proc.stdout) or []:
            net = ipaddress.ip_network(entry["Subnet"], strict=False)
            if net.version == 4:
                return net
    except (json.JSONDecodeError, KeyError, TypeError, ValueError):
        return None
    return None


def down_net(daemon: daemons.Daemon) -> None:
    """Remove Juice Shop's container and the lab network from knight-net's `daemon`; either one gone already is fine."""
    env = daemon.env()
    proc = _docker(daemon, env, "container", "rm", "--force", NET_CONTAINER)
    if proc.returncode != 0 and not _absent(proc):
        raise LabError(f"lab did not stop on {daemon.name}: {_told(proc)}")
    proc = _docker(daemon, env, "network", "rm", NETWORK)
    if proc.returncode != 0 and not _absent(proc):
        raise LabError(f"lab did not stop on {daemon.name}: {_told(proc)}")


def status_net(daemon: daemons.Daemon) -> dict[str, str]:
    """Juice Shop's health on knight-net's `daemon` as `status` maps it: healthy or unhealthy by one probe while it
    runs, `not running (<state>)` otherwise, and nothing when it is not there.

    The state word is the daemon's, which VM root controls, so it is never returned bare: a word such as healthy
    would read as a healthy lab with no probe run. It is cleaned whole, cut at NET_SAID_MAX, and set in a fixed frame.
    """
    env = daemon.env()
    held = _container(daemon, env)
    if held is None:
        return {}
    if held[0] != "running":
        return {NET_SERVICE: f"not running ({(parse.clean(held[0]) or '')[:NET_SAID_MAX]})"}
    return {NET_SERVICE: "healthy" if _probe(daemon, env, net_lab()) else "unhealthy"}


def alerts(out: Path) -> Path:
    """Copy Falco's alert file out of its container to `out`, written owner only, and return `out`.

    The copy runs through the lanes daemon with `docker compose cp` into a private folder of its own, then goes to
    `out` byte for byte: Knight reads nothing in it here (`knight joust ingest` parses it). docker cp copies a link
    as a link, and a pipe as a pipe, so what lands is looked at before it is opened: a regular file no larger than
    parse.FALCO_MAX_INPUT, or it is refused. It is then opened without following a link and without waiting, looked
    at again through the open file in case it was swapped in between, and copied up to that cap. A link at `out` is
    never followed either.
    """
    with tempfile.TemporaryDirectory(prefix="knight-falco-") as private:
        landed = Path(private) / "alerts.json"
        proc = _compose("cp", f"{FALCO}:{ALERT_FILE}", str(landed), profiles=(JOUST,))
        if proc.returncode != 0:
            raise LabError(f"cannot copy Falco's alert file out of the lab: {proc.stderr.strip() or proc.stdout.strip()}")
        try:
            _alert_file(os.lstat(landed))
            src_fd = os.open(landed, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError as exc:
            raise LabError(f"{ALERTS_NOT_REGULAR}: {exc.strerror or exc}") from exc
        with os.fdopen(src_fd, "rb") as src:
            _alert_file(os.fstat(src.fileno()))
            data = src.read(parse.FALCO_MAX_INPUT + 1)
        if len(data) > parse.FALCO_MAX_INPUT:
            raise LabError(ALERTS_TOO_LARGE)
        try:
            fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as dst:
                os.fchmod(dst.fileno(), 0o600)
                dst.write(data)
        except OSError as exc:
            raise LabError(f"cannot write the alert file to {out}: {exc.strerror or exc}") from exc
    return out


def _alert_file(found: os.stat_result) -> None:
    """Refuse what landed for Falco's alert file unless it is a regular file no larger than Falco's input cap."""
    if not stat.S_ISREG(found.st_mode):
        raise LabError(ALERTS_NOT_REGULAR)
    if found.st_size > parse.FALCO_MAX_INPUT:
        raise LabError(ALERTS_TOO_LARGE)
