#!/usr/bin/python3
"""Strip ZAP's image down to a baseline scanner, then prove it, at build time.

`harden.py strip` removes every add-on outside ALLOWED_ADDONS, every
interpreter, shell, compiler, package manager and network tool that
matches FORBIDDEN, every JDK tool but `java`, and the bundled browser and
desktop. `harden.py check` fails the build if any of them is still there,
if an add-on outside the list is present, or if any add-on that is left
declares an active scan rule. The Dockerfile runs both in exec form, so
neither needs a shell.

Why an allow list of add-ons: ZAP's spider hands every page to parsers the
add-ons register, and the openapi, soap and graphql add-ons import any API
definition they find and call every operation in it (POST, PUT, DELETE, on
any server the definition names). Protected mode does not stop them. A
baseline needs the spider, the passive scanner and what they depend on, and
nothing else.
"""

from __future__ import annotations

import fnmatch
import os
import re
import shutil
import sys
import zipfile

PLUGINS = "/zap/plugin"
# The spider and the passive scanner, with their dependencies. callhome is mandatory: ZAP refuses to start
# without it, and `-silent` turns it off. Nothing here imports an API definition or registers an active rule.
ALLOWED_ADDONS = {"callhome", "commonlib", "database", "formhandler", "network", "params", "pscan", "pscanrules", "reports", "retire", "spider"}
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
    "/usr/lib/firefox-esr", "/zap/webswing", "/usr/lib/git-core", "/usr/lib/openssh", "/usr/lib/apt", "/usr/libexec/dpkg",
    "/usr/share/perl", "/usr/local/lib/python3.11/dist-packages/pip", "/usr/lib/python3/dist-packages/pip",
]
REMOVE_FILES = ["/zap/zap-webswing.sh", "/zap/zap-x.sh", "/zap/zap.sh"]
SKIP = ("/proc", "/sys", "/dev", "/tmp", "/usr/share")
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


def strip() -> None:
    for f in os.listdir(PLUGINS):
        if f.endswith(".zap") and addon_id(f) not in ALLOWED_ADDONS:
            os.remove(os.path.join(PLUGINS, f))
    for t in REMOVE_TREES:
        shutil.rmtree(t, ignore_errors=True)
    for f in REMOVE_FILES:
        if os.path.lexists(f):
            os.remove(f)
    for p in list(walk()):
        if forbidden(p):
            os.remove(p)


def check() -> list[str]:
    problems = []
    for f in sorted(os.listdir(PLUGINS)):
        if not f.endswith(".zap"):
            continue
        path = os.path.join(PLUGINS, f)
        ident = addon_id(path)
        if ident not in ALLOWED_ADDONS:
            problems.append(f"add-on {ident} ({f}) is not on the allow list")
        if active_rules(path):
            problems.append(f"add-on {ident} ({f}) declares {active_rules(path)} active scan rules")
    present = {addon_id(os.path.join(PLUGINS, f)) for f in os.listdir(PLUGINS) if f.endswith(".zap")}
    for needed in ("spider", "pscan", "pscanrules", "callhome"):
        if needed not in present:
            problems.append(f"add-on {needed} is missing; the baseline needs it")
    problems += [f"{p} is still in the image" for p in walk() if forbidden(p)]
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
