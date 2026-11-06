#!/usr/bin/python3
"""Strip ZAP's image down to a baseline scanner, then prove it, at build time.

`harden.py strip` keeps two allow lists and removes everything else:
the add-on files in ADDONS, each pinned by SHA-256, and the executables in
ALLOWED_BIN in the command folders (/usr/bin, /usr/sbin, /usr/local/bin,
/usr/local/sbin, and /bin and /sbin where they are folders of their own). It
also removes every JDK tool but `java`, the compilers' own folders, the
pip-installed packages (the AWS command line among them), and the bundled
browser and desktop, and, anywhere else on the filesystem, any executable
whose name matches FORBIDDEN. `harden.py check` fails the build if anything
outside either allow list is left, an add-on file does not match its pin,
or an add-on declares an active scan rule. The Dockerfile runs both in exec
form, so neither needs a shell.

Why an allow list of add-ons: ZAP's spider hands every page to parsers the
add-ons register, and the openapi, soap and graphql add-ons import any API
definition they find and call every operation in it (POST, PUT, DELETE, on
any server the definition names). Protected mode does not stop them. A
baseline needs the spider, the passive scanner and what they depend on, and
nothing else.
"""

from __future__ import annotations

import fnmatch
import hashlib
import os
import re
import shutil
import sys
import zipfile

PLUGINS = "/zap/plugin"
# The spider and the passive scanner, with their dependencies, one file each at the newest version the image
# ships, pinned by SHA-256 (the same bytes in the linux/amd64 and linux/arm64 images). callhome is mandatory:
# ZAP refuses to start without it, and `-silent` turns it off. reports writes the JSON report. Nothing here
# imports an API definition or registers an active scan rule.
ADDONS = {
    "callhome-release-0.23.0.zap": "eadebd4ae60c1865f6811a276a643ebe954328e2e903447bf460d8b3ef691d7f",
    "commonlib-release-1.44.0.zap": "6450205e07248c20e9c8de185268cf1cd571f3cec7f7c0e5d10178b2126834f9",
    "database-alpha-0.9.0.zap": "4c58ca142288d9ddc6ae3fd8fe6815e3894462bae67eb0776e540a2d9ddaf87d",
    "formhandler-beta-6.9.0.zap": "8eab7ea81b630abca1ece0fef2b134c5f43fbf54624a8ff0f9891b539e50b3df",
    "network-beta-0.33.0.zap": "383f816fd5663d359f7bbde662f9a4aaf3fc9de8c59053a4abf7551e3a87d56f",
    "params-release-0.1.0.zap": "f171bc5660c2122a2c2dd47de7ee5c5c1721ce4780acc1fa3b73f7b641116919",
    "pscan-alpha-0.6.0.zap": "269ff66f0d8a8012f156e90e13238606a8d503b99521170649b62c9aa7295927",
    "pscanrules-release-77.zap": "d10b7efa8dd11c94d695cf61fc8658ba71c15d2c660d27e12063d53bd5f81352",
    "reports-release-0.46.0.zap": "2e8d42a48e23aefa8a6174b52aa0a8a6b90aca2da0a8bf94ac61f4aaa070bc2c",
    "retire-release-0.68.0.zap": "fa8ab38e629cb95a9384db380046ab3dd0fd1af3be8b7a2d5139f0ac7ffb6209",
    "spider-release-0.20.0.zap": "82acf7e307fdd4f46ac4d387656370ecad9c2ab940e1c81d9776768bacdedcd5",
}
ALLOWED_ADDONS = {f.split("-", 1)[0] for f in ADDONS}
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
# itself (jspawnhelper starts child processes, jexec runs jar files), the wrapper and this script. Shared
# libraries and Python's own modules stay; every other file that is a program (machine code or a script with
# an interpreter line) is removed, wherever it sits: systemd helpers, GnuPG's dirmngr, package scripts.
ALLOWED_PROGRAMS = re.compile(r"^(/usr/bin/python3\.11|/usr/lib/jvm/[^/]+/(bin/java|lib/jspawnhelper|lib/jexec)|/opt/knight/(baseline|harden)\.py)$")
KEEP_TREES = ("/usr/lib/python3", "/usr/lib/python3.11/")
JAVA_BIN = re.compile(r"^/usr/lib/jvm/[^/]+/bin/")


def addon_id(path: str) -> str:
    """ZAP names an add-on file <id>-<status>-<version>.zap and reads the id from that name."""
    return os.path.basename(path).split("-", 1)[0]


def active_rules(path: str) -> int:
    with zipfile.ZipFile(path) as z:
        return len(re.findall(r"<ascanrule>", z.read("ZapAddOn.xml").decode("utf-8")))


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


def extra_executables(dirs: list[str] | None = None) -> list[str]:
    """Everything in the command folders that is not on ALLOWED_BIN, sorted."""
    return sorted(os.path.join(d, f) for d in (bin_dirs() if dirs is None else dirs) for f in os.listdir(d) if f not in ALLOWED_BIN)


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


def stray_programs(root: str = "/") -> list[str]:
    """Every program under `root` outside ALLOWED_PROGRAMS and Python's own library, sorted, as paths in the image."""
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
            if not ALLOWED_PROGRAMS.match(p) and is_program(os.path.join(top, f)):
                out.append(p)
    return sorted(out)


def sha256(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def strip() -> None:
    for f in os.listdir(PLUGINS):
        if f.endswith(".zap") and f not in ADDONS:
            os.remove(os.path.join(PLUGINS, f))
    for p in extra_executables():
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
    for p in stray_programs():
        os.remove(p)


def check() -> list[str]:
    problems = []
    for f in sorted(os.listdir(PLUGINS)):
        if not f.endswith(".zap"):
            continue
        path = os.path.join(PLUGINS, f)
        ident = addon_id(path)
        if f not in ADDONS:
            problems.append(f"add-on {ident} ({f}) is not on the allow list")
        elif sha256(path) != ADDONS[f]:
            problems.append(f"add-on {f} does not match its pinned SHA-256")
        if active_rules(path):
            problems.append(f"add-on {ident} ({f}) declares {active_rules(path)} active scan rules")
    present = {addon_id(os.path.join(PLUGINS, f)) for f in os.listdir(PLUGINS) if f.endswith(".zap")}
    for needed in ("spider", "pscan", "pscanrules", "callhome"):
        if needed not in present:
            problems.append(f"add-on {needed} is missing; the baseline needs it")
    missing = sorted(set(ADDONS) - set(os.listdir(PLUGINS)))
    problems += [f"pinned add-on {f} is missing" for f in missing]
    problems += [f"{p} is not on the allow list of executables" for p in extra_executables()]
    problems += [f"{p} is still in the image" for p in walk() if forbidden(p)]
    problems += [f"{p} is a program outside the allow list" for p in stray_programs()]
    problems += [f"{t} is still in the image" for t in REMOVE_TREES + REMOVE_FILES if os.path.lexists(t)]
    if not os.access("/usr/bin/java", os.X_OK) or not os.access("/usr/bin/python3", os.X_OK):
        problems.append("java or python3 is missing")
    return problems


def main(argv: list[str]) -> int:
    if argv[1:] == ["strip"]:
        strip()
    elif argv[1:] != ["check"]:
        print("usage: harden.py strip|check", file=sys.stderr)
        return 2
    problems = check()
    for p in problems:
        print(f"harden: {p}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
