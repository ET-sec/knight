#!/usr/bin/python3
"""Strip ZAP's image down to a baseline or an active scanner, then prove it, at build time.

`harden.py strip <mode>` keeps two allow lists and removes everything else:
the add-on files the mode pins (ADDONS for baseline, ACTIVE_ADDONS for
active), each pinned by SHA-256, and the executables in ALLOWED_BIN in the
command folders (/usr/bin, /usr/sbin, /usr/local/bin, /usr/local/sbin, and
/bin and /sbin where they are folders of their own). It also removes every
JDK tool but `java`, the compilers' own folders, the pip-installed packages
(the AWS command line among them), and the bundled browser and desktop,
and, anywhere else on the filesystem, any executable whose name matches
FORBIDDEN. `harden.py check <mode>` fails the build if anything outside
either allow list is left, an add-on file does not match its pin, or an
add-on declares an active scan rule; in the active mode the add-ons in
ACTIVE_RULE_ADDONS may declare them, an add-on on KEEP_OUT is named as
such, and so is a file of an add-on on ACTIVE_DEPENDENCIES that is not its
pinned file. In both modes it also fails when an add-on the image keeps declares a
dependency on another add-on that the image does not keep, or keeps at a
version outside the declared range, since ZAP then refuses to load the
add-on and the scan runs without it. When it finds no problem, `check`
prints one positive line (kept): the number of add-on files kept, each id
and version, and that every declared dependency is met. The mode is
baseline when none is given. containers/zap/Dockerfile runs both steps in the
baseline mode and containers/zap-active/Dockerfile in the active mode, each in exec
form, so neither needs a shell; each check step is a fixed script that runs
`check` as a child and fails the build unless it exits 0 and prints that
line with the count the step expects, so a harden.py that does nothing
cannot pass it.

Why an allow list of add-ons: ZAP's spider hands every page to parsers the
add-ons register, and the openapi, soap and graphql add-ons import any API
definition they find and call every operation in it (POST, PUT, DELETE, on
any server the definition names). Protected mode does not stop them. A
baseline needs the spider, the passive scanner and what they depend on, and
nothing else; the active image adds the released active scan rules and the
one add-on they declare that the baseline lacks, oast, held inert by the
active image's wrapper, and nothing else. The active image also keeps one
program the baseline does not: Knight's in-image wrapper at ACTIVE_WRAPPER,
which ZAP's API scan runs under, at that one path alone.
"""

from __future__ import annotations

import fnmatch
import hashlib
import os
import re
import shutil
import sys
import zipfile
from xml.etree import ElementTree

PLUGINS = "/zap/plugin"
# The spider and the passive scanner, with their dependencies, one file each at the newest version the image
# ships, pinned by SHA-256 (the same bytes in the linux/amd64 and linux/arm64 images). callhome is mandatory:
# ZAP refuses to start without it, and `-silent` turns it off. reports writes the JSON report. Nothing here
# imports an API definition or registers an active scan rule.
ADDONS = {
    "callhome-release-0.23.0.zap": "eadebd4ae60c1865f6811a276a643ebe954328e2e903447bf460d8b3ef691d7f",
    "commonlib-release-1.45.0.zap": "f09eb7f64708be0781f7b443462d0fad33c272ccb115f0760522e00472750dfc",
    "database-alpha-0.9.0.zap": "4c58ca142288d9ddc6ae3fd8fe6815e3894462bae67eb0776e540a2d9ddaf87d",
    "formhandler-beta-6.9.0.zap": "8eab7ea81b630abca1ece0fef2b134c5f43fbf54624a8ff0f9891b539e50b3df",
    "network-beta-0.33.0.zap": "383f816fd5663d359f7bbde662f9a4aaf3fc9de8c59053a4abf7551e3a87d56f",
    "params-release-0.1.0.zap": "f171bc5660c2122a2c2dd47de7ee5c5c1721ce4780acc1fa3b73f7b641116919",
    "pscan-alpha-0.6.0.zap": "269ff66f0d8a8012f156e90e13238606a8d503b99521170649b62c9aa7295927",
    "pscanrules-release-79.zap": "824545a0c66bb0525f614153e6aee80ed10ae6a133d1624deddf85c219f6ba2d",
    "reports-release-0.46.0.zap": "2e8d42a48e23aefa8a6174b52aa0a8a6b90aca2da0a8bf94ac61f4aaa070bc2c",
    "retire-release-0.69.0.zap": "11510b96a24fe2e18251c8166d26148c19c7853bf11353c684e02a996ca5129c",
    "spider-release-0.20.0.zap": "82acf7e307fdd4f46ac4d387656370ecad9c2ab940e1c81d9776768bacdedcd5",
}
ALLOWED_ADDONS = {f.split("-", 1)[0] for f in ADDONS}
# The active image (containers/zap-active/): the baseline's add-ons, the released active scan rules, the one file of ascanrules
# release 84 the pinned base image ships (it needs commonlib 1.40 or later, and ADDONS holds 1.45.0), the one add-on
# ACTIVE_DEPENDENCIES lets in, oast 0.26.0, and the one beta rule add-on let in for rule 40046,
# ascanrulesBeta release 67, which the base image does not ship and the zap-active Dockerfile fetches at its pinned
# SHA-256 (its deps commonlib, database, network and oast are all met by add-ons the image already keeps). Each is the
# same bytes in the linux/amd64 and linux/arm64 images (a ZAP add-on is platform-independent). The 2.17.1 image ships
# no other ascanrules or oast file (2.17.0 shipped release 78 and 0.24.0 too, which `strip active` removed).
ACTIVE_ADDONS = {
    **ADDONS,
    "ascanrules-release-84.zap": "f3c0f8a9c1bcac5a8b43b63d219a698fc5656f96cf4ad4197f8b088d089d2d84",
    # ascanrulesBeta enters the active image for one rule: its server-side request forgery rule 40046, the
    # out-of-band callback the lab's blind fixture is confirmed by. The base image does not ship it, so the zap-active
    # Dockerfile fetches this one version from the maker's release at this SHA-256; containers/zap-active/active.py holds it to
    # rule 40046 alone (ACTIVE_BETA_RULES), so no other rule it declares may be turned on by any policy.
    "ascanrulesBeta-beta-67.zap": "81e84d592b1f7ad803470bcc8d8b659d4f7e21370546a482b606207e57a7db69",
    "oast-beta-0.26.0.zap": "d1471b0bbcd75315d7d142bbd4675d950aefbd31ad39e999b6df8f09a97bda0e",
}
# The add-ons whose active scan rules the active image may hold; any other add-on that declares one fails its check.
# ascanrulesBeta is here for its one released rule the slice needs (40046); active.py confines which of its rules a
# policy may enable to ACTIVE_BETA_RULES.
ACTIVE_RULE_ADDONS = {"ascanrules", "ascanrulesBeta"}
# Add-on ids the active image keeps only because an add-on it keeps declares them, each with the reason, and named in
# its check when a file of one is there that is not its pinned file. Being on this list gives no leave to declare
# active scan rules. oast plants callback addresses in requests, can call an outside server and listens for callbacks:
# containers/zap-active/active.py holds it inert on every run, and the baseline image never keeps it.
ACTIVE_DEPENDENCIES = {
    "oast": "ascanrules release 84 declares oast >= 0.7.0, and ZAP loads no rule of ascanrules without it; "
            "oast declares no active scan rule, and zap-active/active.py holds it inert on every run",
}
# Add-on ids the active image never holds, named in its check: rules not yet released (beta, alpha), importers of API
# definitions, fuzzers and brute force, scripts and automation, browsers and request editors. Any other add-on off
# ACTIVE_ADDONS is refused too; this list says which ones were weighed and kept out. The out-of-band callback add-on,
# oast, was on it until it was found that ascanrules needs it; it is on ACTIVE_DEPENDENCIES now. ascanrulesBeta came
# off it: the active image takes it for one released rule (40046), held to that one rule by active.py's
# ACTIVE_BETA_RULES, while ascanrulesAlpha and every other rule add-on stay out.
KEEP_OUT = frozenset({
    "ascanrulesAlpha", "openapi", "soap", "graphql", "postman", "websocket", "authhelper", "sequence",
    "paramdigger", "fuzz", "bruteforce", "mcp", "llm", "scripts", "automation", "requester", "retest", "client",
    "selenium", "spiderAjax", "accessControl", "encoder", "exim", "grpc",
})
MODES = {"baseline": ADDONS, "active": ACTIVE_ADDONS}
# The add-ons each mode's scan cannot run without.
NEEDED = {"baseline": ("spider", "pscan", "pscanrules", "callhome"), "active": ("spider", "pscan", "pscanrules", "callhome", "ascanrules")}
# The only executables left in the command folders: the JRE's launcher (a link into the JDK by way of
# /etc/alternatives) and python3, which runs the wrapper. The same names on arm64 and amd64.
BIN_DIRS = ["/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/bin", "/sbin"]
ALLOWED_BIN = {"java", "python3", "python3.11"}
# Executable names no baseline scan needs and an attacker in the container would want.
FORBIDDEN = [
    "sh", "bash", "dash", "rbash", "zsh", "ksh", "csh", "tcsh", "busybox",
    "perl", "perl5*", "perlbug", "perldoc", "perlivp", "perlthanks", "tclsh*", "wish*", "awk", "gawk", "mawk",
    "jshell", "jrunscript", "javac", "jdb", "jar", "jarsigner", "javadoc", "javap", "jcmd", "jconsole", "jdeprscan",
    "jdeps", "jfr", "jhsdb", "jimage", "jinfo", "jlink", "jmap", "jmod", "jpackage", "jps", "jstack", "jstat", "jstatd",
    "keytool", "rmiregistry", "serialver",
    "git", "git-*", "ssh", "ssh-*", "scp", "sftp", "openssl", "gpg", "gpgv",
    "apt", "apt-*", "dpkg", "dpkg-*", "pip", "pip3*",
    "script", "scriptreplay", "unshare", "nsenter", "chroot", "su", "sudo", "setpriv",
    "curl", "wget", "nc", "nc.*", "netcat", "ncat", "socat", "telnet",
    "gcc", "gcc-*", "cc", "c++", "g++*", "cpp*", "ld", "ld.*", "as", "make",
]
REMOVE_TREES = [
    "/usr/lib/gcc", "/usr/libexec/gcc", "/usr/local/lib/python3.11/dist-packages", "/usr/local/aws-cli",
    "/usr/lib/firefox-esr", "/zap/webswing", "/usr/lib/git-core", "/usr/lib/openssh", "/usr/lib/apt", "/usr/libexec/dpkg",
    "/usr/share/perl", "/usr/local/lib/python3.11/dist-packages/pip", "/usr/lib/python3/dist-packages/pip",
]
REMOVE_FILES = ["/zap/zap-webswing.sh", "/zap/zap-x.sh", "/zap/zap.sh"]
SKIP = ("/proc", "/sys", "/dev", "/tmp", "/usr/share")
# Programs allowed anywhere on the filesystem: python3, the JRE's launcher and the two helpers the JRE runs
# itself (jspawnhelper starts child processes, jexec runs jar files), the mode's own wrapper (baseline.py in the
# baseline image, active.py in the active one: /opt/knight/<mode>.py, so each image holds the other's as a stray
# program) and this script. Shared libraries and Python's own modules stay; every other file that is a program
# (machine code or a script with an interpreter line) is removed, wherever it sits: systemd helpers, GnuPG's
# dirmngr, package scripts.
# The in-image wrapper (sandbox/wrapper/), which Knight starts as process 1 of a call whose profile declares output, at the one
# path src/knight/container.py WRAPPER names in every wrapped image. ZAP's API scan runs under it,
# so the active image allows a program at this path and nowhere else, a regular file and not a link; the
# baseline image allows none. Any other program either image gains still fails its check.
ACTIVE_WRAPPER = "/usr/local/bin/knight-wrapper"
ALLOWED_PROGRAMS = {
    mode: re.compile(rf"^(/usr/bin/python3\.11|/usr/lib/jvm/[^/]+/(bin/java|lib/jspawnhelper|lib/jexec)|/opt/knight/({mode}|harden)\.py"
                     + (f"|{re.escape(ACTIVE_WRAPPER)}" if mode == "active" else "") + ")$")
    for mode in MODES
}
KEEP_TREES = ("/usr/lib/python3", "/usr/lib/python3.11/")
JAVA_BIN = re.compile(r"^/usr/lib/jvm/[^/]+/bin/")


def addon_id(path: str) -> str:
    """ZAP names an add-on file <id>-<status>-<version>.zap and reads the id from that name."""
    return os.path.basename(path).split("-", 1)[0]


def active_rules(path: str) -> int:
    with zipfile.ZipFile(path) as z:
        return len(re.findall(r"<ascanrule>", z.read("ZapAddOn.xml").decode("utf-8")))


# An add-on's version, as ZAP's files write it: one to three numbers, so release 84 reads as 84.0.0. A dependency's
# range is bounds joined by &, each a version with or without >=, >, <=, < or = before it. A bound with no operator
# is read as jsemver, the library ZAP checks ranges with, reads it: a full version of three numbers is that version
# alone, and a partial one is every version it begins, so 1 is >= 1.0.0 and < 2.0.0 and 1.40 is >= 1.40.0 and
# < 1.41.0.
VERSION = re.compile(r"\d+(\.\d+){0,2}")
BOUND = re.compile(r"\s*(>=|<=|>|<|=)?\s*(\d+(?:\.\d+){0,2})\s*")
COMPARE = {">=": tuple.__ge__, ">": tuple.__gt__, "<=": tuple.__le__, "<": tuple.__lt__, "=": tuple.__eq__}


def version(text: str | None) -> tuple[int, ...] | None:
    """`text` as three numbers, or None when it is not one to three numbers joined by dots."""
    text = (text or "").strip()
    if not VERSION.fullmatch(text):
        return None
    parts = [int(p) for p in text.split(".")]
    return tuple(parts + [0] * (3 - len(parts)))


def in_range(have: tuple[int, ...], spec: str) -> bool | None:
    """Whether the version `have` meets the range `spec`; an empty range is any version. None when a bound of it is
    not of the form above, so a range this check cannot read fails the build rather than pass it."""
    if not spec:
        return True
    bounds = [BOUND.fullmatch(term) for term in spec.split("&")]
    if not all(bounds):
        return None
    return all(meets(have, m.group(1), m.group(2)) for m in bounds if m)


def meets(have: tuple[int, ...], op: str | None, bound: str) -> bool:
    """Whether `have` meets one bound of a range: `op` before the version `bound`, or no operator (see VERSION)."""
    parts = [int(p) for p in bound.split(".")]
    low = tuple(parts + [0] * (3 - len(parts)))
    if op is None and len(parts) < 3:
        high = tuple(parts[:-1] + [parts[-1] + 1] + [0] * (3 - len(parts)))
        return low <= have < high
    return COMPARE[op or "="](have, low)


def dependency_problems() -> list[str]:
    """Every add-on dependency that an add-on in PLUGINS declares in its ZapAddOn.xml (<dependencies><addons> under
    <zapaddon>, each an id and an optional range) and the folder does not meet: the add-on is not there, or a file of
    it is there at a version outside the range. A dependency declared by one of an add-on's extensions is left alone,
    since ZAP then skips that extension and still loads the add-on (ascanrules' payloader needs custompayloads)."""
    files = sorted(f for f in os.listdir(PLUGINS) if f.endswith(".zap"))
    manifests, problems = {}, []
    for f in files:
        try:
            with zipfile.ZipFile(os.path.join(PLUGINS, f)) as z:
                manifests[f] = ElementTree.fromstring(z.read("ZapAddOn.xml"))
        except (zipfile.BadZipFile, KeyError, ElementTree.ParseError):
            problems.append(f"add-on {addon_id(f)} ({f}) has no ZapAddOn.xml this check can read")
    for f, manifest in manifests.items():
        for dep in manifest.findall("dependencies/addons/addon"):
            need, spec = (dep.findtext("id") or "").strip(), (dep.findtext("version") or "").strip()
            wanted = f"add-on {addon_id(f)} ({f}) needs add-on {need}" + (f" {spec}" if spec else "")
            kept = [k for k in manifests if addon_id(k) == need]
            if not kept:
                problems.append(f"{wanted}, which the image does not keep")
            for k in kept:
                text = (manifests[k].findtext("version") or "").strip()
                have = version(text)
                met = None if have is None else in_range(have, spec)
                if have is None:
                    problems.append(f"{wanted}, and {k} declares no version this check can read")
                elif met is None:
                    problems.append(f"{wanted}, a version range this check cannot read")
                elif not met:
                    problems.append(f"{wanted}, and the image keeps {k} at {text}")
    return problems


def walk():
    for top, dirs, files in os.walk("/", followlinks=False):
        if top.startswith(SKIP) and top != "/":
            dirs[:] = []
            continue
        dirs[:] = [d for d in dirs if os.path.join(top, d) not in SKIP]
        for f in files + [d for d in dirs if os.path.islink(os.path.join(top, d))]:
            yield os.path.join(top, f)


def forbidden(path: str) -> bool:
    name = os.path.basename(path)
    if JAVA_BIN.match(path) and name != "java":
        return True
    if not (os.path.islink(path) or os.access(path, os.X_OK)):
        return False
    return any(fnmatch.fnmatchcase(name, p) for p in FORBIDDEN)


def bin_dirs() -> list[str]:
    """The command folders that are folders of their own; /bin and /sbin are links to /usr on Debian."""
    seen, out = set(), []
    for d in BIN_DIRS:
        if os.path.isdir(d) and not os.path.islink(d) and os.path.realpath(d) not in seen:
            seen.add(os.path.realpath(d))
            out.append(d)
    return out


def extra_executables(dirs: list[str] | None = None, mode: str = "baseline") -> list[str]:
    """Everything in the command folders that is not on ALLOWED_BIN, sorted; in the active mode, the wrapper at
    ACTIVE_WRAPPER is let through too when it is a regular file and not a link."""
    def wrapper(path: str) -> bool:
        return mode == "active" and path == ACTIVE_WRAPPER and os.path.isfile(path) and not os.path.islink(path)

    return sorted(p for d in (bin_dirs() if dirs is None else dirs) for f in os.listdir(d)
                  if f not in ALLOWED_BIN and not wrapper(p := os.path.join(d, f)))


def is_program(path: str) -> bool:
    """A regular file that is machine code or a script with an interpreter line, and not a shared library."""
    try:
        if os.path.islink(path) or not os.path.isfile(path) or ".so" in os.path.basename(path):
            return False
        with open(path, "rb") as fh:
            head = fh.read(4)
    except OSError:
        return False
    return head == b"\x7fELF" or head[:2] == b"#!"


def stray_programs(root: str = "/", mode: str = "baseline") -> list[str]:
    """Every program under `root` outside the allow list of `mode` (ALLOWED_PROGRAMS) and Python's own library, sorted,
    as paths in the image."""
    allowed = ALLOWED_PROGRAMS[mode]
    out = []
    for top, dirs, files in os.walk(root, followlinks=False):
        here = "/" + os.path.relpath(top, root).lstrip(".").lstrip("/")
        if here in ("/proc", "/sys", "/dev", "/tmp"):
            dirs[:] = []
            continue
        if here.startswith(KEEP_TREES):
            continue
        for f in files:
            p = os.path.join(here.rstrip("/"), f) if here != "/" else "/" + f
            if not allowed.match(p) and is_program(os.path.join(top, f)):
                out.append(p)
    return sorted(out)


def sha256(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def pinned(mode: str) -> dict[str, str]:
    """The add-on files `mode` keeps, each with its SHA-256. Raises ValueError for a mode that is not baseline or active."""
    if mode not in MODES:
        raise ValueError(f"unknown mode {mode!r}: the mode is baseline or active")
    return MODES[mode]


def strip(mode: str = "baseline") -> None:
    addons = pinned(mode)
    for f in os.listdir(PLUGINS):
        if f.endswith(".zap") and f not in addons:
            os.remove(os.path.join(PLUGINS, f))
    for p in extra_executables(mode=mode):
        if os.path.isdir(p) and not os.path.islink(p):
            shutil.rmtree(p)
        else:
            os.remove(p)
    for t in REMOVE_TREES:
        shutil.rmtree(t, ignore_errors=True)
    for f in REMOVE_FILES:
        if os.path.lexists(f):
            os.remove(f)
    for p in list(walk()):
        if forbidden(p):
            os.remove(p)
    for p in stray_programs(mode=mode):
        os.remove(p)


def check(mode: str = "baseline") -> list[str]:
    """Every problem with the image in `mode`. The baseline mode's checks of files, pins and rules say exactly what
    they said before the active mode existed; the active mode also names an add-on on KEEP_OUT and a file of an add-on
    on ACTIVE_DEPENDENCIES that is not its pinned file, and lets ACTIVE_RULE_ADDONS declare active rules. Both modes name every declared add-on dependency the image does not meet
    (dependency_problems)."""
    addons = pinned(mode)
    active = mode == "active"
    problems = []
    for f in sorted(os.listdir(PLUGINS)):
        if not f.endswith(".zap"):
            continue
        path = os.path.join(PLUGINS, f)
        ident = addon_id(path)
        if active and ident in KEEP_OUT:
            problems.append(f"add-on {ident} ({f}) is on the keep-out list")
        if active and ident in ACTIVE_DEPENDENCIES and f not in addons:
            problems.append(f"add-on {ident} ({f}) is a dependency the active image lets in at its pinned file alone")
        if f not in addons:
            problems.append(f"add-on {ident} ({f}) is not on the allow list")
        elif sha256(path) != addons[f]:
            problems.append(f"add-on {f} does not match its pinned SHA-256")
        if active_rules(path) and not (active and ident in ACTIVE_RULE_ADDONS):
            problems.append(f"add-on {ident} ({f}) declares {active_rules(path)} active scan rules")
    present = {addon_id(os.path.join(PLUGINS, f)) for f in os.listdir(PLUGINS) if f.endswith(".zap")}
    for needed in NEEDED[mode]:
        if needed not in present:
            problems.append(f"add-on {needed} is missing; " + ("the active scan needs it" if active else "the baseline needs it"))
    problems += dependency_problems()
    missing = sorted(set(addons) - set(os.listdir(PLUGINS)))
    problems += [f"pinned add-on {f} is missing" for f in missing]
    problems += [f"{p} is not on the allow list of executables" for p in extra_executables(mode=mode)]
    problems += [f"{p} is still in the image" for p in walk() if forbidden(p)]
    problems += [f"{p} is a program outside the allow list" for p in stray_programs(mode=mode)]
    problems += [f"{t} is still in the image" for t in REMOVE_TREES + REMOVE_FILES if os.path.lexists(t)]
    if not os.access("/usr/bin/java", os.X_OK) or not os.access("/usr/bin/python3", os.X_OK):
        problems.append("java or python3 is missing")
    return problems


def kept(mode: str) -> str:
    """The one line `harden.py check <mode>` prints when the image passes: how many add-on files it keeps, each one's
    id and the version its ZapAddOn.xml declares, and that every add-on dependency they declare is met. Each Dockerfile
    step needs this line, with the count it expects for its mode, beside exit 0."""
    files = sorted(f for f in os.listdir(PLUGINS) if f.endswith(".zap"))
    named = []
    for f in files:
        with zipfile.ZipFile(os.path.join(PLUGINS, f)) as z:
            named.append(f"{addon_id(f)} {(ElementTree.fromstring(z.read('ZapAddOn.xml')).findtext('version') or '').strip()}")
    return f"harden: the {mode} image keeps {len(files)} add-ons: {', '.join(named)}; every add-on dependency they declare is met"


def main(argv: list[str]) -> int:
    step, mode = (argv[1:] + ["baseline"])[:2] if len(argv) in (2, 3) else ("", "")
    if step not in ("strip", "check") or mode not in MODES:
        print("usage: harden.py strip|check [baseline|active]", file=sys.stderr)
        return 2
    if step == "strip":
        strip(mode)
    problems = check(mode)
    for p in problems:
        print(f"harden: {p}", file=sys.stderr)
    if step == "check" and not problems:
        print(kept(mode), file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
