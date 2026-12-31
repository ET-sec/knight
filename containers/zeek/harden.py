#!/usr/bin/python3
"""Cut Zeek's image down to Zeek alone, then prove it, at build time (containers/zeek/Dockerfile).

It runs once, as root, in exec form, with the image's own python3. First it installs Debian's newer builds of the packages RAISED
names, from the files the Dockerfile fetched by hash, and has dpkg take out the packages UNNEEDED names, whole: each has a hole Debian
or its makers mended, and Zeek needs none of them. The build fails unless dpkg then lists each raised package at its version and
none of the others. The packages' own scripts need the image's shell, so this comes before the shells go. Then it takes out:

- every file of the Debian packages PACKAGES names: python3 and its libraries, perl, which Debian's base holds as an
  interpreter like python3, git, jq, net-tools, procps and the two shells, each read from dpkg's own list
  of that package's files. A shared library, a name that holds ".so", stays: a
  library runs only inside a program that loads it, and zeek may load one. This step leaves dpkg's database as it is, so a scanner
  still reads what the image was built from, but the packages' own install and removal scripts go;
- every program in Zeek's own bin folder but zeek: zeekctl, zkg and the rest are Python or shell scripts, or tools no
  call runs, and the two folders ZEEK_FOLDERS names with them;
- any file left in a command folder under a name FORBIDDEN holds.

Then it walks the whole file system and fails the build, naming each, when a program FORBIDDEN names is left anywhere,
when Zeek's bin folder holds anything but zeek, when zeek is gone, or when a package REQUIRED names was not found, so a
base that renames one is read again by hand. When it finds no problem it prints one line saying what it took out. The
python3 running it is among the files it takes out, so every module it uses is imported first, and the Dockerfile's
next step runs zeek itself, which shows that Zeek still starts with what is left.
"""

from __future__ import annotations

import os
import stat
import subprocess
import sys

DPKG_INFO = "/var/lib/dpkg/info"
# Where the Dockerfile lays the packages it fetched, those of both architectures.
DEBS = "/opt/knight/debs"
# Each package raised past the base image's build, with the version its file holds.
RAISED = {"libc-bin": "2.41-12+deb13u6", "libc6": "2.41-12+deb13u6", "libdbus-1-3": "1.16.6-0+deb13u1", "libssl3t64": "3.5.10-1~deb13u1"}
# Packages with a mended hole that no call needs: the password programs, the openssl program and its old ciphers, and a web
# client of Node.js. dpkg removes them, so its database no longer lists them and a scanner reads what is there.
UNNEEDED = ("login.defs", "node-undici", "openssl", "openssl-provider-legacy", "passwd")
# The Debian packages whose files go, by the name before any ":architecture": a name, or a prefix ending in "*".
PACKAGES = ("python3*", "libpython3*", "perl*", "git", "git-man", "jq", "net-tools", "procps", "dash", "bash")
# The packages the plan names, each of which must be found, so a base that renames one fails the build here.
REQUIRED = ("python3", "git", "jq", "net-tools", "procps", "dash")
ZEEK_BIN = "/usr/local/zeek/bin"
ZEEK = f"{ZEEK_BIN}/zeek"
# Zeek's own Python folder, and zeekctl's folder of helper scripts, which no call reads.
ZEEK_FOLDERS = ("/usr/local/zeek/lib/zeek/python", "/usr/local/zeek/share/zeekctl")
# The folders a program is found in by its name.
COMMAND_DIRS = ("/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", ZEEK_BIN)
# No program of these names, or starting with these words, may be left anywhere.
FORBIDDEN = frozenset({"sh", "bash", "dash", "rbash", "git", "jq", "netstat", "ifconfig", "route", "arp", "ps", "top",
                       "pgrep", "pkill", "zkg", "zeekctl"})
FORBIDDEN_STARTS = ("python", "pydoc", "perl", "git-")
# What the walk never reads: the kernel's own file systems.
SKIPPED = ("/proc", "/sys", "/dev")


def forbidden(name: str) -> bool:
    return name in FORBIDDEN or name.startswith(FORBIDDEN_STARTS)


def named(package: str) -> bool:
    return any(package.startswith(p[:-1]) if p.endswith("*") else package == p for p in PACKAGES)


def dpkg(*words: str) -> str:
    """What a dpkg program prints; the build ends with its own words when it fails."""
    ran = subprocess.run(words, check=False, capture_output=True, text=True, env={**os.environ, "DEBIAN_FRONTEND": "noninteractive"})
    if ran.returncode != 0:
        raise SystemExit(f"harden: {' '.join(words[:2])} ended {ran.returncode}: {ran.stderr[-2000:]}")
    return ran.stdout


def raise_packages() -> list[str]:
    """Install the raised packages of this architecture, take out the unneeded ones and the fetched files, and return every way
    dpkg's list then differs from that, in words."""
    arch = dpkg("dpkg", "--print-architecture").strip()
    files = sorted(name for name in os.listdir(DEBS) if name.endswith(f"_{arch}.deb"))
    if [name.split("_")[0] for name in files] != sorted(RAISED):
        return [f"{DEBS} holds {files} for {arch}, and not one file for each of {sorted(RAISED)}"]
    # A base image that comes with a newer build keeps it, and the list below then names the package, so the build fails.
    dpkg("dpkg", "--install", "--refuse-downgrade", *(os.path.join(DEBS, name) for name in files))
    dpkg("dpkg", "--purge", "--force-depends", "--force-remove-essential", *UNNEEDED)
    for name in os.listdir(DEBS):
        os.remove(os.path.join(DEBS, name))
    os.rmdir(DEBS)
    listed = dict(line.split(" ", 1) for line in dpkg("dpkg-query", "--show", "--showformat=${Package} ${Version} ${db:Status-Status}\\n").splitlines())
    problems = [f"{name} is {listed.get(name, 'not there')}, and not {version} installed" for name, version in RAISED.items()
                if listed.get(name) != f"{version} installed"]
    return problems + [f"the package {name} is left: {listed[name]}" for name in UNNEEDED if name in listed]


def gone(path: str) -> bool:
    """Take out one file or link; a folder, or a path that is not there, is left alone."""
    if os.path.islink(path) or os.path.isfile(path):
        os.remove(path)
        return True
    return False


def strip() -> tuple[set[str], int]:
    """Take out every file of the named packages but their shared libraries, every program of Zeek's bin folder but zeek,
    the folders of ZEEK_FOLDERS, and any file left in a command folder under a forbidden name. Returns the packages found and
    how many files went."""
    found: set[str] = set()
    removed = 0
    for entry in sorted(os.listdir(DPKG_INFO)):
        package = entry.removesuffix(".list").split(":")[0]
        if not entry.endswith(".list") or not named(package):
            continue
        found.add(package)
        with open(os.path.join(DPKG_INFO, entry), encoding="utf-8") as listed:
            paths = [line.rstrip("\n") for line in listed if line.strip()]
        for path in paths:
            if ".so" not in os.path.basename(path):
                removed += gone(path)
        # The package's own install and removal scripts, beside its list. They can run and nothing calls them any more.
        for script in ("config", "postinst", "postrm", "preinst", "prerm"):
            removed += gone(os.path.join(DPKG_INFO, f"{entry.removesuffix('.list')}.{script}"))
    for name in sorted(os.listdir(ZEEK_BIN)):
        if name != "zeek":
            removed += gone(os.path.join(ZEEK_BIN, name))
    for whole in ZEEK_FOLDERS:
        for top, folders, files in os.walk(whole, topdown=False):
            for name in files:
                removed += gone(os.path.join(top, name))
            for name in folders:
                path = os.path.join(top, name)
                if os.path.islink(path):
                    removed += gone(path)
                else:
                    os.rmdir(path)
        if os.path.isdir(whole):
            os.rmdir(whole)
    for folder in COMMAND_DIRS:
        if os.path.isdir(folder):
            for name in sorted(os.listdir(folder)):
                if forbidden(name):
                    removed += gone(os.path.join(folder, name))
    return found, removed


def check(found: set[str]) -> list[str]:
    """Every way the image is not Zeek alone, in words; none when it is."""
    problems = [f"no Debian package {name} was found to take out; read the base image again" for name in REQUIRED if name not in found]
    if not (os.path.isfile(ZEEK) and os.access(ZEEK, os.X_OK)):
        problems.append(f"{ZEEK} is gone or cannot run")
    problems += [f"{ZEEK_BIN}/{name} is left" for name in sorted(os.listdir(ZEEK_BIN)) if name != "zeek"]
    problems += [f"{whole} is left" for whole in ZEEK_FOLDERS if os.path.lexists(whole)]
    for top, folders, files in os.walk("/"):
        folders[:] = [f for f in folders if os.path.join(top, f) not in SKIPPED]
        for name in files:
            path = os.path.join(top, name)
            # A program is a file, or a link to one, with an execute bit; a link that leads nowhere runs nothing.
            try:
                program = forbidden(name) and stat.S_ISREG(os.stat(path).st_mode) and os.access(path, os.X_OK)
            except OSError:
                continue
            if program:
                problems.append(f"{path} is left")
    return problems


def main() -> int:
    raised = raise_packages()
    found, removed = strip()
    problems = raised + check(found)
    for problem in problems:
        sys.stderr.write(f"harden: {problem}\n")
    if problems:
        return 1
    sys.stdout.write(f"harden: {len(RAISED)} packages raised and {len(UNNEEDED)} taken out by dpkg; took out {removed} files of {len(found)} packages ({', '.join(sorted(found))}) and every "
                     "Zeek program but zeek; no shell, python3, perl, git, jq, net-tools or procps program is left\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
