"""How each third-party tool Knight builds is checked before it is used: the trust root table.

config/supply/trust.yaml holds one row per third-party tool Knight builds from a folder of its own. A row names what
the tool's upstream signs (`kind`, one of `TRUST_KINDS`), the key or identity Knight pins for it, the only HTTPS hosts
a fetch for it may reach, a second source where the upstream signs nothing Knight checks, and the cooldown a new
release waits. `trust_rows` reads the table from the checkout (`knight.gate.repo_root`) and nowhere else: never from
the network and never from the Knight home, so the roots change only with a Knight release. It refuses the whole
table on any problem, and `problems` lists every one, so `scripts/check_repo.py` and a run refuse the same table.

An OpenPGP row's key file is read once and checked against its SHA-256 pin, and the row carries the bytes that were
checked, so what a signature is later verified against is what was pinned.

OPA has no row and never gets one: it is the gate's judge, pinned by hash in `src/knight/opa.py` and in the anchor's
`[toolchain]`, and it moves only with a Knight release.

Each folder with a row also holds a tool lock, `tool.lock`, naming the exact artifacts Knight builds the tool from.
The lock sits in the folder, so the folder hash covers it and a lock edit moves the exec_sha256 of every call built
from the folder (launch plan D3, option A). `read_lock` reads one, and `lock_problems` holds each to its row and to
the pins its folder builds from; the tool lock section below says how.

A machine lock in the Knight home, `machine_lock_path`, can hold a row per tool that replaces the folder's committed
lock in the context Knight hashes and builds (`effective_lock`), so exec_sha256 names the version installed on this
machine. It is never trust data: a row is held to the folder's committed lock, and the trust table stays the
checkout's. The machine lock section below says how. Beside it, the manifest (`manifest_path`) keeps the image id
`install` built for each tool, and the two move together; the install section at the end says how.

This module imports only the standard library and PyYAML at load time, so the repository checker, which runs without
Knight's dependencies, reads the table through it.

Acronyms: Open Policy Agent (OPA), OpenPGP (the Open Pretty Good Privacy standard), Secure Hash Algorithm 256
(SHA-256), HyperText Transfer Protocol Secure (HTTPS), Python Package Index (PyPI), JavaScript Object Notation
(JSON).
"""

from __future__ import annotations

import base64
import contextlib
import binascii
import datetime
import errno
import fcntl
import hashlib
import functools
import http.client
import json
import os
import posixpath
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Hashable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Any

import yaml

from knight import layout, packed

if TYPE_CHECKING:
    from knight.daemons import Daemon

FORMAT = "knight-trust/1"
TABLE = "trust.yaml"
KEYS = "keys"
# What an upstream signs. Order is the order error messages list them in.
TRUST_KINDS = ("openpgp", "openpgp_list", "gosumdb", "registry_digest", "pypi_hash", "npm_lock", "sigstore", "none")
# Kinds whose signature Knight does not check, so a version is checked against a second source.
# Sigstore is one until a verifier is approved.
NEEDS_SECOND_SOURCE = frozenset({"registry_digest", "pypi_hash", "npm_lock", "sigstore", "none"})
# Kinds that pin a key file.
KEYED = frozenset({"openpgp", "openpgp_list"})
# The kind of an upstream that signs no release file itself, only one list of its release's file hashes, as Wireshark
# does: the list is an OpenPGP cleartext signed message, and a file is taken only when that list names its SHA-256
# (verify_openpgp_list).
SIGNED_LIST = "openpgp_list"
# What an upstream calls its release file, for a catalog tool that is not named as its upstream's release is.
RELEASE_NAMES = {"tshark": "wireshark"}
# Kinds whose identity is empty: the lock's own hashes are what Knight checks.
NO_IDENTITY = frozenset({"registry_digest", "pypi_hash", "npm_lock", "none"})
# The tools knight tools install and the daily scan (scripts/tool_freshness.py) take with no pinned signer identity,
# named as config/supply/trust.yaml names them: ZAP, the Scrapling crawler, garak, mcp-scan (Snyk Agent Scan), pyrit
# (PyRIT) among them, each with its reason below. Each installs from its build folder once the consented lock agrees with the pins the folder builds
# from (`pin_problems`): ZAP's base image digest, which the Docker build pulls by, and the wheel hashes of Scrapling,
# garak, Snyk Agent Scan and PyRIT, which pip checks, with the PyTorch CPU wheels containers/garak/requirements.txt names by
# address and hash. Any other tool with no identity is refused, and a listed tool that has an identity is fetched and
# verified like any other (`exempt`).
# ZAP and Scrapling are here because nobody has yet confirmed what their upstreams sign.
# garak joined on 2026-11-09 for another reason: PyPI publishes no attestation for its
# release, checked that day on the provenance address of the 0.17.1 wheel and source file and on 2026-12-22 on the
# 0.18.0 wheel's. Its control is the hash-locked containers/garak/requirements.txt: pip --require-hashes checks the garak wheel and
# every requirement under it, LiteLLM and the PyTorch wheels included, against the hashes that file pins, and the lock
# agrees with that hash.
# garak leaves this set once PyPI attests a garak release Knight pins.
# mcp-scan joined on 2026-11-13 for garak's reason: PyPI publishes no attestation for
# its release, checked that day on the provenance address of the 0.6.11 wheel and source file and on 2026-12-22 on
# 0.7.4's. Its control is the hash-locked containers/agent-scan/requirements.txt, which pip --require-hashes checks the same way,
# and its image runs the tool's inspect mode only. mcp-scan leaves this set once PyPI attests a snyk-agent-scan release
# Knight pins.
# pyrit joined on 2026-11-30 for garak's reason: PyPI's provenance address answered 404
# for the pyrit 1.2.1 wheel and source file, the 1.2.0 wheel and the 1.1.0 wheel, checked on 2026-11-29. Its control
# is the hash-locked containers/pyrit/requirements.txt, which pip --require-hashes checks the same way. The exemption is looked at
# again at each PyRIT version bump: that commit repeats the provenance check, and pyrit leaves this set in it once
# the release has provenance.
# invoke-atomic joined on 2026-12-05 because none of its upstreams
# publishes a signature Knight can check, as checked that day, and on 2026-12-24 for the PowerShell 7.7.1 release that is
# pinned now: it carries hashes.sha256 and no .asc or .sig; Invoke-AtomicRedTeam 2.3.0 carries only the PowerShell Gallery's package hash
# (no signature block in any script or manifest, no .signature.p7s, no release files on GitHub); atomic-red-team has
# no releases at all and is pinned by commit; the Ubuntu packages behind its ssh client are pinned from the snapshot
# archive. Its control is containers/invoke-atomic/tool.lock, which pins every artifact by SHA-256, and containers/invoke-atomic/Dockerfile,
# which fetches each one by an ADD --checksum line the Docker build checks (`_checked_adds`), fetches nothing else at
# build and nothing at run time. invoke-atomic leaves this set in the commit that pins a release whose upstream signs
# it in a form Knight checks; PowerShell from Microsoft's signed apt repository, which needs a supply kind Knight does
# not have, is still open. jwt_tool joined on 2026-12-14 because its upstream signs nothing:
# ticarpi/jwt_tool publishes no release file and no signature, and its tag v2.3.0 names a commit alone. Its control is
# containers/jwt_tool/tool.lock, which pins the source archive of that commit and each Python requirement's file from PyPI by
# SHA-256, and containers/jwt_tool/Dockerfile, which fetches each by an ADD --checksum line the Docker build checks
# (`_checked_adds`), installs the requirements offline from those files by pip --require-hashes, and fetches nothing
# else at build and nothing at run time. jwt_tool leaves this set in the commit that pins a release its upstream signs
# in a form Knight checks.
# playwright joined on the date in its trust row: containers/browser/ builds from Microsoft's
# Playwright image pinned by digest and installs its wheels pinned by hash, and containers/browser/tool.lock names the two
# Linux wheels by those hashes.
# smugglex joined on 2026-12-07 because its upstream publishes no signature Knight can
# check: release v0.4.0 carries only a .sha256 file beside each Linux tarball, and no .asc, .sig or Sigstore bundle.
# The install trusts the prebuilt binary in those tarballs by its SHA-256 alone; Knight does not build smugglex from
# source. Its control is containers/smugglex/tool.lock, which pins both tarballs by SHA-256 and size, and containers/smugglex/Dockerfile,
# which fetches each by an ADD --checksum line the Docker build checks (`_checked_adds`) and fetches nothing else at
# build and nothing at run time. The .sha256 files are the second place to compare a hash. smugglex leaves this set in
# the commit that pins a release its upstream signs in a form Knight checks.
# The Web Cache Vulnerability Scanner was on this set from 2026-12-10 until Knight built it from source
# through the Go module proxy, as naabu is built: its trust row is gosumdb, and
# it is held by go.sum, not by name.
# proxy joined on 2026-12-21 for garak's reason:
# PyPI publishes no attestation for h11 0.16.0 and the project has no trusted publishing, checked on 2026-12-14.
# proxy is no catalog tool but Knight's own recording relay (IN_HOUSE), and h11 is its one package. Its
# control is the hash-locked sandbox/proxy/requirements.txt, which names h11 alone by the wheel's SHA-256, installed with
# pip --require-hashes --only-binary=:all:, so no source build ever runs. Adding it widens this exemption.
# proxy leaves this set in the commit that pins an h11 release PyPI attests, once Knight has a verifier for that attestation, as for garak
# and playwright. stealth joined with the disguised crawl, for Playwright's reason: patchright's two Linux wheels of 1.64.4 carry a
# PyPI attestation from Trusted Publishing (Kaliiiiiiiiii-Vinyzu/patchright-python, workflow patchright_release.yml,
# environment pypi), checked on 2026-12-22, which Knight has no Sigstore verifier to check. Its control is the
# hash-locked containers/stealth/requirements.txt, installed with --require-hashes --only-binary=:all:, and the base image's
# digest. It leaves this set with playwright, once Knight checks a PyPI attestation.
# re-identify is held by ORDERED because nothing LIEF 1.0.0 publishes
# signs a wheel, checked on 2026-12-06: PyPI's provenance address answered 404 for the cp312-abi3 manylinux x86_64 and
# aarch64 wheels its image installs, GitHub holds no artifact attestation for them, and LIEF's 1.0.0 release carries no
# signature or checksum file. LIEF signs its source alone: the tag 1.0.0 is OpenPGP signed by the key with fingerprint
# 15E3463748FE6F81D8EEB0CE1CD1ECEDEF86C95E, and that signature covers no wheel. Its control is the hash-locked
# containers/re-identify/requirements.txt, which pip --require-hashes checks the same way, and its base pinned by digest. Read again
# on 2026-12-22: both wheels answer 404 still, PyPI lists provenance for none of the 77 files of LIEF 1.0.0,
# LIEF declares no dependency and the image holds no capa, so those two wheels are all it installs and both are unsigned.
# re-identify leaves that list once PyPI attests a LIEF release Knight pins, or once Knight builds LIEF from the signed
# tag and checks the tag's signature.
# ghidra is held by ORDERED because Ghidra signs no release: its 12.2 release holds
# one zip and no signature, checked on 2026-12-22 on the release page, and GitHub holds no artifact attestation for
# the zip. Its build also takes Gradle 9.9.4, whose release carries an OpenPGP signature beside the zip, by the key with
# fingerprint EA96F38569C044AAEF7FCF732887F479B0B9771A (https://gradle.org/keys/), so Gradle is not what that line
# is for: the image's build checks it with gpgv against that key before anything opens the zip. It passes as
# verify_openpgp does, REFUSING_STATUS included, so a revoked or expired key stops the build. A trust row holds one
# signer for the whole tool, and Ghidra has none. The build also takes guava 33.7.2 from Maven Central, in place of the 32.1.3 inside
# Ghidra's zip, which has a published hole; the signature beside it is not checked. Its control is containers/ghidra/tool.lock, which pins both zips, the
# signature and guava by SHA-256 and size, and containers/ghidra/Dockerfile, which fetches each by an ADD --checksum line the Docker build
# checks (`_checked_adds`) and fetches nothing else at build and nothing at run time. The second place to compare each
# hash is the SHA-256 in Ghidra's release notes and the .sha256 files Gradle and Maven Central publish. ghidra leaves that list in the
# commit that pins a release Ghidra signs in a form Knight checks.
# rea is held by ORDERED for another reason: npm attests its release with Sigstore, and Knight has no verifier for that. The signed
# statement for rea-agents 7.2.0 names REA's repository, its commit and the SHA-512 npm gives, read on 2026-12-27; the signature on
# it was not checked. Its control is containers/rea/package-lock.json, which pins every package of its tree by the npm registry's
# address and its SHA-512 (`_npm_tree`), installed by one npm step of one exact form that runs no package's script (`_npm_runs`),
# and containers/rea/tool.lock, which pins REA's own package by that SHA-512 and the four files Ghidra's build takes as
# containers/ghidra/tool.lock does. rea leaves that list in the commit that pins its signer, once Knight has a Sigstore verifier.
# None of the three is on this set: ORDERED holds each by its fingerprint, by the maintainer's order of 2026-12-27.
# graphql-cop joined on 2026-12-31, by the maintainer's order of 2026-12-27 to turn on every tool: its upstream signs neither
# its tags nor a release. Its control is containers/graphql-cop/tool.lock, which pins the one source tarball by address, SHA-256
# and size, fetched by an ADD --checksum line (`_checked_adds`), and no package is installed beside it. It leaves this set in
# the commit that finds a signature to check. sqlmap joined the same day by the same order, and by the maintainer's yes of
# 2026-12-31 to build it on the user's machine as nmap is: its control is containers/sqlmap/tool.lock, of the same form.
NO_IDENTITY_EXEMPT = frozenset({"zap", "scrapling", "garak", "mcp-scan", "pyrit", "invoke-atomic", "jwt_tool", "playwright", "smugglex",
                                "proxy", "stealth", "graphql-cop", "sqlmap"})
# The tools Knight may build here from their makers' Go source (trust kind gosumdb), by name. A tool of that kind that is
# not named waits for the maintainer: the consent screen says so, the install and the daily freshness scan fetch and
# build nothing for it, and knight doctor names it, though its modules verify against its go.sum. So nothing but a name
# written here opens one: a new tool, a lost line and a no all leave it shut. naabu and the Web Cache Vulnerability
# Scanner stood here first; nuclei and kubescape came with the maintainer's yes of 2026-12-27,
# and subfinder, ffuf, grpcurl, S3Scanner and dnsx with that of 2026-12-31.
GO_SOURCE_AGREED = frozenset({"dnsx", "ffuf", "grpcurl", "kubescape", "naabu", "nuclei", "s3scanner", "subfinder", "web-cache-vulnerability-scanner"})
# The tools Knight may take by a list of hashes their makers sign and no signature on the file itself (trust kind
# openpgp_list), by name, under the same rule. tshark stands here since the maintainer's yes of 2026-12-27 to packet capture in the
# practice lab, which decision 0007's note says (tests/test_livelab.py holds the two together); src/knight/daemons.py refuses a
# capture anywhere else.
SIGNED_LIST_AGREED = frozenset({"tshark"})
# The statuses the gate lets run (policy/gate.rego `runnable`, held equal by a test); a tool of either installs.
RUNNABLE = frozenset({"current", "deprecated"})
# The proposed tools the install takes all the same, each with the day of the maintainer's yes, its words or the order it stands on, and
# where that stands. Nobody else's word puts a name here. The install and the daily freshness scan look at
# the whole line and not at the name alone (`agreed_problem`), so a proposed tool with no line, or with one that lacks a
# part, is refused; scripts/check_repo.py refuses such a line too, and one for a tool that is proposed no longer. The gate
# refuses every call of a proposed tool all the same. None stands here today: Ghidra, REA and re-identify left the set
# when they turned current, by the maintainer's decision of 2026-12-31. A tool with a line here is still left out of
# the install unless a person asks for it by name (`left_out`).
PROPOSED_AGREED: dict[str, tuple[str, str, str]] = {}
# The tools with no signer Knight can check that install all the same by the maintainer's order of 2026-12-27, each with its
# fingerprint: every hash its committed lock names and every package its folder's requirements files name, or all its package-lock.json says, each with its version and
# hashes (`fingerprint`). A line opens its tool for those files of upstream's
# alone; Knight's own beside them, the Dockerfile above all, move the image's build hash. A lock or a package that is another disagrees with it
# (`pin_problems`), so the screen, the install and the daily freshness scan refuse the tool until a person writes the new line here.
# The base images are held by their digests in the Dockerfile, as any tool's are. It opens nothing else: the tool's status, its class, its signature before an attack, the
# cooldown and every pin of its build folder hold as they do for any tool.
ORDER = "by the maintainer's order of 2026-12-27 to turn on every tool"
ORDERED: dict[str, str] = {
    "ghidra": ("2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67, "
               "7a07590a1bf2663451b3d2b06423fc5e2a88fb292e736b820808767696d07c65, "
               "b2e9488498a2495d12f499d55c9a16fc48b1961ef051d384e13276e333de9f9b, "
               "b530942257fb935f8b2cfaa5f8eb5bd59c555fd8e8d01b8ce98912e077ea606c"),
    "rea": ("2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67, "
            "7a07590a1bf2663451b3d2b06423fc5e2a88fb292e736b820808767696d07c65, "
            "b2e9488498a2495d12f499d55c9a16fc48b1961ef051d384e13276e333de9f9b, "
            "b530942257fb935f8b2cfaa5f8eb5bd59c555fd8e8d01b8ce98912e077ea606c, "
            "sha512-cI5q3PhNHIhvpKtY3tqkIDcdfo79S2gcM3xtzzkkz1YYqEyfk7uvu20niLCqvMqyS4Eel03cEfxzg3xj8Ku4pg==, "
            "npm:3db12e096521e5f44f75b5f9aec4f4f50626b6482ea652558309de13458482e0"),
    "re-identify": ("41ff868f5328fc8e5237a9e1f4718590e0ee9180c1422b3e4948b7116ba4517c, "
                    "a9e4b9e165bde0163624e159c8c7a096e3d6f671371c70d008baac7ac1f04f0d, "
                    "packages:00d61e5ca275ffeb9f42cc1026288a7e3f1bc73430e2a474953d4c02f45cce7f"),
    "zeek": ("0637cf06d62cb22ef7b285b2e9b43a2ad6c27efcd6cc477e4b17115ded573031, "
             "4974b72a1dbe563e3331c9072a670707773bd4c416cb06d3aad7c1962703e468, "
             "4b4eaf64e5c5eccbbd561f30620f4e37e66b32de0cde5f90c7c44f5c2a42fc56, "
             "7d13d05db22254e52543a80774e1218ac0acb1a8cb95a492090467d60263c489, "
             "d31c57efd9f75dbc86732f016ef7fb244edd9d0908186aaeddc7b6fb9109ff99, "
             "dd40c7d860e114b554160c0c2834b91dd2d8f01d0ed20c7c429621aee15dd3b0, "
             "e9bb3497fa0def62266ef6300d07ce830ef52d52922352723417d3719ef87f0e, "
             "ebcfd639bfc151e63d4826ea573aebc2a1cda2e0558b544fe712ea0fbd58ac30, "
             "sha256:3e411089767bdcb3c5e6c07c1326d8bbad95a7a5515c7fc345ca48373ca66366"),
}
# rea's line was written anew on 2026-12-31 for ws 8.23.4 (NPM_OVERRULED), under the maintainer's general permission; the maintainer has not
# looked at that fingerprint. So the consent screen says it beside the order (`_exempt_words`). The words go out once the maintainer has.
ORDERED_ANEW = {"rea": "its fingerprint was written anew on 2026-12-31 for a mend, and the maintainer has not looked at it"}
# What the tools chain's tool_installed entry for such a tool says, under "exempt".
EXEMPT_BY_NAME = "no signer identity, exempt by name"
# Why a tool that waits for the maintainer (`unasked`) is refused, in the screen's and the fetch's words, by trust kind.
UNASKED = {"gosumdb": "the maintainer has not agreed yet to a tool built here from its makers' Go source",
           SIGNED_LIST: "the maintainer has not agreed yet to take a download by its makers' signed list of hashes"}
# What the consent screen says after the tool's name of why it installs with no signer identity, as its trust row
# says: garak, mcp-scan and pyrit have no signer to check, ZAP and Scrapling wait until somebody confirms what their
# upstreams sign, and Playwright's wheels carry an attestation Knight has no Sigstore verifier to check.
_NO_ATTESTATION = "installs by pinned hash only: PyPI publishes no attestation for its release, so there is no signer to check"
_UNTIL_P3 = "installs without one, since nobody has yet confirmed what its upstream signs"
# invoke-atomic's upstreams are not on PyPI, so the PyPI sentence would be false for it.
# smugglex, a GitHub release, takes the same words.
_NO_SIGNATURE = "installs by pinned hash only: its upstreams publish no signature Knight can check"
_NO_VERIFIER = ("installs by pinned hash only: PyPI attests its wheels, but Knight has no Sigstore verifier to check "
                "that attestation")
# The relay is not the package it installs, so its sentence names the package: the screen
# shows "proxy, Knight's own relay, installs h11 0.16.0 ...". The version is held to sandbox/proxy/tool.lock's by
# tests/test_supply_relay.py.
_RELAY_NO_ATTESTATION = ("installs h11 0.16.0 by pinned hash only: PyPI publishes no attestation for that release, so "
                         "there is no signer to check")
EXEMPT_WORDS = {"zap": _UNTIL_P3, "scrapling": _UNTIL_P3, "garak": _NO_ATTESTATION, "mcp-scan": _NO_ATTESTATION,
                "pyrit": _NO_ATTESTATION, "invoke-atomic": _NO_SIGNATURE, "jwt_tool": _NO_SIGNATURE, "playwright": _NO_VERIFIER,
                "smugglex": _NO_SIGNATURE, "graphql-cop": _NO_SIGNATURE, "sqlmap": _NO_SIGNATURE, "proxy": _RELAY_NO_ATTESTATION, "stealth": _NO_VERIFIER}
# The build folders that take a tool lock and a trust row and are no
# catalog tool, each with what a catalog entry would carry for the consent screen: its build folder, what it is, its
# one package, and that package's official source and licence. The screen shows each after the catalog's tools. One
# entry, the recording relay; a test refuses any other. The gate never reads this list: no call names it as a tool.
IN_HOUSE: dict[str, dict[str, str]] = {
    "proxy": {"folder": "proxy", "what": "Knight's own relay", "package": "h11",
              "upstream": "https://github.com/python-hyper/h11", "license": "MIT"},
}
ROW_KEYS = ("tool", "kind", "identity", "key_file", "file_sha256", "hosts", "second_source", "cooldown_days")
# The judge's names, refused as a row however they are written.
JUDGE = frozenset({"opa", "open-policy-agent", "openpolicyagent"})
MAX_COOLDOWN_DAYS = 365

TOOL = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
FINGERPRINT = re.compile(r"[0-9A-F]{40}")
SHA256 = re.compile(r"[0-9a-f]{64}")
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
# Two labels or more, the last starting with a letter, so an address never passes for a name.
HOST_NAME = re.compile(rf"{LABEL}(?:\.{LABEL})*\.[a-z](?:[a-z0-9-]{{0,61}}[a-z0-9])?")
HOST = re.compile(rf"https://(?P<host>{HOST_NAME.pattern})")
# A Go checksum database verifier key: <name>+<first four bytes of SHA-256(name, newline, key), as hex>+<base64 key>,
# where the key is one algorithm byte (1, Ed25519) and 32 key bytes.
GOSUMDB = re.compile(rf"(?P<name>{HOST_NAME.pattern})\+(?P<hash>[0-9a-f]{{8}})\+(?P<key>[A-Za-z0-9+/]{{44}})")
ED25519 = 1
# A Sigstore identity: the certificate's subject, a space, and the issuer's address.
SIGSTORE = re.compile(r"(\S+) (https://\S+)")


class TrustRootError(Exception):
    """The trust root table cannot be read, or one of its rows breaks a rule."""


@dataclass(frozen=True)
class TrustRow:
    """One tool's trust root. `hosts` holds bare host names; `key` holds the key file's bytes as checked."""

    tool: str
    kind: str
    identity: str
    key_file: str
    file_sha256: str
    key: bytes
    hosts: tuple[str, ...]
    second_source: tuple[str, ...]
    cooldown_days: int


class _Loader(yaml.SafeLoader):
    """PyYAML's safe loader, refusing a mapping that holds one key twice; a plain load keeps the last silently."""


def _mapping(loader: yaml.SafeLoader, node: yaml.MappingNode) -> dict[Hashable, Any]:
    seen: set[Hashable] = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node)
        if isinstance(key, Hashable):
            if key in seen:
                raise yaml.constructor.ConstructorError(None, None, f"duplicate key {key!r}", key_node.start_mark)
            seen.add(key)
    return loader.construct_mapping(node)


_Loader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping)


def folder(root: Path | None = None) -> Path:
    """config/supply in the checkout (`root`, by default the gate's root), where the table and its keys live."""
    if root is None:
        # Imported here: the repository checker loads this module without the package's dependencies.
        from knight.gate import repo_root

        root = repo_root()
    return root / "config" / "supply"


def trust_rows(root: Path | None = None) -> tuple[TrustRow, ...]:
    """Every row of the table in the checkout, in the table's order; raises TrustRootError on any problem."""
    rows, found = _read(folder(root))
    if found:
        raise TrustRootError("config/supply/trust.yaml: " + "; ".join(found))
    return rows


def problems(root: Path | None = None) -> list[str]:
    """Every problem with the table in the checkout, in the table's order; empty when trust_rows reads it."""
    return _read(folder(root))[1]


def _read(where: Path) -> tuple[tuple[TrustRow, ...], list[str]]:
    shown = "config/supply/" + TABLE
    try:
        # _Loader is a SafeLoader subclass that also refuses a duplicate key; it is driven directly so no
        # general yaml.load call (which Knight's Semgrep rule unsafe-load refuses) appears in the tree.
        loader = _Loader((where / TABLE).read_bytes().decode("utf-8"))
        try:
            doc = loader.get_single_data()
        finally:
            loader.dispose()
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        return (), [f"cannot read {shown}: {' '.join(str(exc).split())}"]
    if not isinstance(doc, dict) or set(doc) != {"format", "rows"}:
        return (), [f"{shown} must be a mapping of format and rows, and nothing else"]
    if doc["format"] != FORMAT:
        return (), [f"format must be {FORMAT}, the one this Knight reads"]
    if not isinstance(doc["rows"], list) or not doc["rows"]:
        return (), ["rows must be a list of one or more rows"]
    rows: list[TrustRow] = []
    found: list[str] = []
    seen: set[str] = set()
    for index, raw in enumerate(doc["rows"]):
        row = _row(where, index, raw, found)
        if row is None:
            continue
        if row.tool in seen:
            found.append(f"{row.tool}: listed twice")
            continue
        seen.add(row.tool)
        rows.append(row)
    return tuple(rows), found


def _row(where: Path, index: int, raw: object, found: list[str]) -> TrustRow | None:
    """The row at `index`, or None with each of its problems added to `found`."""
    if not isinstance(raw, dict):
        found.append(f"row {index + 1}: must be a mapping")
        return None
    tool = raw.get("tool")
    name = tool if isinstance(tool, str) and tool else f"row {index + 1}"
    before = len(found)
    found.extend(f"{name}: missing {key}" for key in ROW_KEYS if key not in raw)
    found.extend(f"{name}: unknown key {key}" for key in sorted(map(str, set(raw) - set(ROW_KEYS))))
    if len(found) > before:
        return None
    if isinstance(tool, str) and tool.lower() in JUDGE:
        found.append(f"{tool}: OPA is Knight's judge, pinned by hash in src/knight/opa.py and the anchor's [toolchain]; "
                     "it moves only with a Knight release and has no trust row")
        return None
    if not isinstance(tool, str) or not TOOL.fullmatch(tool):
        found.append(f"{name}: tool must be a catalog tool's name, lower case")
        return None
    kind, identity, key_file, file_sha256 = raw["kind"], raw["identity"], raw["key_file"], raw["file_sha256"]
    if kind not in TRUST_KINDS:
        found.append(f"{tool}: kind {kind!r} is not one of {', '.join(TRUST_KINDS)}")
        return None
    if not all(isinstance(v, str) for v in (identity, key_file, file_sha256)):
        found.append(f"{tool}: identity, key_file and file_sha256 must be strings")
        return None
    _identity(tool, kind, identity, found)
    key = _key(where, tool, kind, key_file, file_sha256, found)
    hosts = _hosts(tool, raw["hosts"], found)
    second = raw["second_source"]
    if not isinstance(second, list) or not all(isinstance(s, str) and s.strip() for s in second):
        found.append(f"{tool}: second_source must be a list of non-empty strings")
    elif kind in NEEDS_SECOND_SOURCE and not second:
        found.append(f"{tool}: kind {kind} has no signature Knight checks, so second_source must name at least one "
                     "second source")
    days = raw["cooldown_days"]
    if type(days) is not int or not 0 <= days <= MAX_COOLDOWN_DAYS:
        found.append(f"{tool}: cooldown_days must be a whole number of days from 0 to {MAX_COOLDOWN_DAYS}")
    if len(found) > before:
        return None
    return TrustRow(tool=tool, kind=kind, identity=identity, key_file=key_file, file_sha256=file_sha256, key=key,
                    hosts=hosts, second_source=tuple(second), cooldown_days=days)


def _identity(tool: str, kind: str, identity: str, found: list[str]) -> None:
    if kind in NO_IDENTITY:
        if identity:
            found.append(f"{tool}: kind {kind} pins no identity, so identity must be empty")
    elif kind in KEYED:
        if not FINGERPRINT.fullmatch(identity):
            found.append(f"{tool}: kind {kind} needs identity to be the key's fingerprint, 40 upper-case hexadecimal "
                         "digits")
    elif kind == "gosumdb":
        if not _verifier_key(identity):
            found.append(f"{tool}: kind gosumdb needs identity to be the checksum database's verifier key line, "
                         "<name>+<key hash>+<Ed25519 key>")
    elif kind == "sigstore" and not SIGSTORE.fullmatch(identity):
        found.append(f"{tool}: kind sigstore needs identity to be the certificate identity, a space, and the issuer's "
                     "https:// address")


def _verifier_key(line: str) -> bool:
    """Whether `line` is a well-formed Go checksum database verifier key whose key hash matches its key."""
    match = GOSUMDB.fullmatch(line)
    if match is None:
        return False
    name, key_hash, encoded = match["name"], match["hash"], match["key"]
    try:
        key = base64.b64decode(encoded, validate=True)
    except binascii.Error:
        return False
    if len(key) != 33 or key[0] != ED25519:
        return False
    return hashlib.sha256(name.encode() + b"\n" + key).hexdigest()[:8] == key_hash


def _key(where: Path, tool: str, kind: str, key_file: str, file_sha256: str, found: list[str]) -> bytes:
    """The key file's bytes for a keyed row, checked against its pin; b"" for any other row or on a problem."""
    if kind not in KEYED:
        if key_file or file_sha256:
            found.append(f"{tool}: kind {kind} pins no key, so key_file and file_sha256 must be empty")
        return b""
    if not key_file:
        found.append(f"{tool}: kind {kind} needs key_file, a file under config/supply/{KEYS}/")
        return b""
    if not SHA256.fullmatch(file_sha256):
        found.append(f"{tool}: kind {kind} needs file_sha256, the 64 hexadecimal digit SHA-256 of its key file")
        return b""
    relative = PurePosixPath(key_file)
    path = where / key_file
    keys = (where / KEYS).resolve()
    inside = (not relative.is_absolute() and ".." not in relative.parts and len(relative.parts) == 2
              and relative.parts[0] == KEYS and path.resolve().parent == keys)
    if not inside or path.is_symlink() or not path.is_file():
        found.append(f"{tool}: key_file {key_file} is not a file under config/supply/{KEYS}/")
        return b""
    try:
        data = path.read_bytes()
    except OSError as exc:
        found.append(f"{tool}: cannot read {key_file}: {exc}")
        return b""
    got = hashlib.sha256(data).hexdigest()
    if got != file_sha256:
        found.append(f"{tool}: {key_file} has SHA-256 {got}, pinned {file_sha256}; a key changes only with a Knight "
                     "release that moves its pin")
        return b""
    return data


def _hosts(tool: str, raw: object, found: list[str]) -> tuple[str, ...]:
    """The bare host names of a row's `hosts`, each written https://<host name>."""
    if not isinstance(raw, list):
        found.append(f"{tool}: hosts must be a list")
        return ()
    hosts: list[str] = []
    for entry in raw:
        match = HOST.fullmatch(entry) if isinstance(entry, str) else None
        if match is None:
            if isinstance(entry, str) and entry.lower().startswith("http://"):
                found.append(f"{tool}: host {entry} is plain HTTP; a fetch reaches HTTPS hosts only")
            else:
                found.append(f"{tool}: host {entry!r} must be https:// and a lower-case host name, with no port, path "
                             "or user")
            continue
        if match["host"] in hosts:
            found.append(f"{tool}: host {entry} is listed twice")
            continue
        hosts.append(match["host"])
    return tuple(hosts)


# --- the tool lock -------------------------------------------------------------------------------------------------
#
# Each third-party build folder carries a tool lock, `tool.lock`: what Knight builds the folder's tool from. The lock
# sits in the folder, so the folder hash (images.source_sha256) covers it, and a lock edit moves `build:<folder>@<hash>`
# and with it the exec_sha256 of every call built from the folder; an approval, a standing entry or a plan bound to the
# old hash then refuses (launch plan D3, option A; `knight-exec/1` is unchanged).
#
# A lock is one JSON object, written as `canonical_lock_bytes` gives it, which is the encoding binding.canonical_bytes
# uses: sorted keys, no spaces, UTF-8, no trailing newline. `lock_sha256` is the SHA-256 of those bytes, so it is the
# SHA-256 of the committed file.

LOCK_FORMAT = "knight-tool-lock/1"
LOCK = "tool.lock"
# `repo`: the lock committed in a build folder, the version Knight's CI tested. `latest`: a machine lock row, the
# user's latest verified version.
TIERS = ("repo", "latest")
LOCK_KEYS = ("format", "tool", "version", "tier", "artifacts", "signer", "signature", "released", "folder")
# What a lock's artifacts are, by the kind of its trust row: a file fetched by address (a tarball, a wheel), a Go
# module checked against the Go checksum database, or an image pinned by digest. Beside its image, and only there, a lock of
# kind registry_digest may name files the image lacks (`_shape_of`), each held as a file of kind none is.
FILE_KEYS = frozenset({"name", "url", "sha256", "size"})
MODULE_KEYS = frozenset({"name", "path", "version", "h1"})
IMAGE_KEYS = frozenset({"name", "ref"})
# An npm package, named by the SHA-512 npm itself checks and the folder's package-lock.json repeats. It takes no SHA-256: no
# step of the build would check one, and the consent screen would show it as checked.
PACKAGE_KEYS = frozenset({"name", "url", "integrity"})
# `package`: one npm package, the tool's own, and beside it any file the build fetches by a checked ADD line.
ARTIFACT_SHAPE = {"openpgp": "file", "openpgp_list": "file", "gosumdb": "module", "registry_digest": "image", "pypi_hash": "file",
                  "npm_lock": "package", "sigstore": "file", "none": "file"}
# A build folder's name, as images.FOLDER reads it.
FOLDER = re.compile(r"[a-z0-9_-]+")
VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}")
# A tilde may stand inside a name, as in a Debian package's version, and never first, where a shell reads it as a home folder.
FILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._~+-]{0,199}")
# An HTTPS address with a host name and a plain path: no port, user, query or fragment.
URL = re.compile(rf"https://(?P<host>{HOST_NAME.pattern})/(?P<path>[A-Za-z0-9._~/+-]+)")
MODULE_PATH = re.compile(r"[a-z0-9.-]+\.[a-z]+(?:/[A-Za-z0-9._~-]+)+")
MODULE_VERSION = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+incompatible)?")
H1 = re.compile(r"h1:[A-Za-z0-9+/]{43}=")
IMAGE_REF = re.compile(r"(?P<name>[a-z0-9][a-z0-9._/-]*(?::[0-9]+)?/[a-z0-9._/-]+):(?P<tag>[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})"
                       r"@sha256:[0-9a-f]{64}")
# An npm package's name, scoped or not, and the address and hash npm's own lock gives it: the public registry's address of
# one version's tarball, and one SHA-512 in base64.
NPM_HOST = "registry.npmjs.org"
NPM_NAME = r"(?:@[a-z0-9~-][a-z0-9._~-]*/)?[A-Za-z0-9~-][A-Za-z0-9._~-]*"
NPM_TARBALL = re.compile(rf"https://{re.escape(NPM_HOST)}/(?P<package>{NPM_NAME})/-/(?P<file>[A-Za-z0-9._~-]+)\.tgz")
NPM_INTEGRITY = re.compile(r"sha512-[A-Za-z0-9+/]{86}==")
WHEEL = re.compile(r"(?P<dist>[A-Za-z0-9_.]+)-(?P<version>[^-]+)-.+\.whl")
DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
# The largest artifact a lock may name, four gibibytes.
MAX_SIZE = 4 << 30


class LockError(Exception):
    """A tool lock cannot be read, or breaks a rule."""


def canonical_lock_bytes(entry: dict[str, Any]) -> bytes:
    """The exact bytes of a lock entry: sorted-key compact JSON in UTF-8, as binding.canonical_bytes encodes."""
    return json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def lock_sha256(entry: dict[str, Any]) -> str:
    """The SHA-256 of a lock entry's canonical bytes, in lower-case hex: the SHA-256 of a committed tool.lock."""
    return hashlib.sha256(canonical_lock_bytes(entry)).hexdigest()


def _repo(root: Path | None) -> Path:
    if root is None:
        # Imported here: the repository checker loads this module without the package's dependencies.
        from knight.gate import repo_root

        root = repo_root()
    return root


def read_lock(name: str, root: Path | None = None) -> dict[str, Any]:
    """The committed tool lock of build folder `name` in the checkout (`root`, by default the gate's root).

    Raises LockError when the folder names OPA, the file is missing, a symbolic link or not a regular file, is not
    canonical JSON, or breaks a rule of `knight-tool-lock/1`, or when the lock names another folder or is not the
    repository tier. Only the lock's own shape is checked here; `lock_problems` holds it to its trust row and pins.
    """
    shown = f"{layout.place(name)}/{LOCK}"
    if not FOLDER.fullmatch(name):
        raise LockError(f"{shown}: {name!r} is not one build folder name")
    if name in JUDGE:
        raise LockError(f"{shown}: {_JUDGE_TEXT}")
    path = layout.folder(name, _repo(root)) / LOCK
    if (link := layout.linked(name, _repo(root))) is not None:
        raise LockError(f"{shown}: {link} is a symbolic link; a build folder is a real folder in the repository")
    if path.is_symlink():
        raise LockError(f"{shown}: is a symbolic link; a lock is a regular file in its build folder")
    if not path.exists():
        raise LockError(f"{shown}: missing")
    if not path.is_file():
        raise LockError(f"{shown}: is not a regular file")
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise LockError(f"{shown}: cannot be read: {exc}") from exc
    entry = parse_lock(data, shown)
    if entry["folder"] != name:
        raise LockError(f"{shown}: names folder {entry['folder']}, and it sits in {name}")
    if entry["tier"] != "repo":
        raise LockError(f"{shown}: tier is {entry['tier']}; a lock committed in a build folder is the repo tier")
    return entry


def parse_lock(data: bytes, shown: str) -> dict[str, Any]:
    """The lock entry `data` holds; raises LockError, naming `shown`, unless it is a canonical `knight-tool-lock/1`."""
    try:
        entry = json.loads(data.decode("utf-8"), object_pairs_hook=_no_duplicates, parse_constant=_no_constant)
    except (UnicodeDecodeError, ValueError) as exc:
        raise LockError(f"{shown}: not JSON: {exc}") from exc
    if not isinstance(entry, dict):
        raise LockError(f"{shown}: must be one JSON object")
    found = _lock_shape(entry)
    if found:
        raise LockError(f"{shown}: " + "; ".join(found))
    if data != canonical_lock_bytes(entry):
        raise LockError(f"{shown}: not canonical JSON; write it as supply.canonical_lock_bytes gives it, sorted keys, "
                        "no spaces and no trailing newline, so its SHA-256 is the lock hash")
    return entry


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value
    return out


def _no_constant(name: str) -> Any:
    raise ValueError(f"{name} is not a JSON number")


_JUDGE_TEXT = ("OPA is Knight's judge, pinned by hash in src/knight/opa.py and the anchor's [toolchain]; it moves only "
               "with a Knight release and has no tool lock")


def _lock_shape(entry: dict[str, Any]) -> list[str]:
    """Every rule of `knight-tool-lock/1` the entry breaks, in the order of LOCK_KEYS."""
    found = [f"missing {key}" for key in LOCK_KEYS if key not in entry]
    found.extend(f"unknown key {key}" for key in sorted(set(entry) - set(LOCK_KEYS)))
    if found:
        return found
    tool, folder_name = entry["tool"], entry["folder"]
    if isinstance(tool, str) and tool.lower() in JUDGE or isinstance(folder_name, str) and folder_name.lower() in JUDGE:
        return [_JUDGE_TEXT]
    if entry["format"] != LOCK_FORMAT:
        found.append(f"format must be {LOCK_FORMAT}, the one this Knight reads")
    if not isinstance(tool, str) or not TOOL.fullmatch(tool):
        found.append("tool must be a catalog tool's name, lower case")
    if not isinstance(entry["version"], str) or not VERSION.fullmatch(entry["version"]):
        found.append("version must be the upstream's version, letters, digits, dots, plus signs, underscores and "
                     "hyphens")
    if entry["tier"] not in TIERS:
        found.append(f"tier must be one of {', '.join(TIERS)}")
    if not isinstance(folder_name, str) or not FOLDER.fullmatch(folder_name):
        found.append("folder must be one build folder name")
    if not isinstance(entry["released"], str) or not _date(entry["released"]):
        found.append("released must be a date, YYYY-MM-DD, the upstream's release date")
    signer = entry["signer"]
    kind = signer.get("kind") if isinstance(signer, dict) else None
    if not isinstance(signer, dict) or set(signer) != {"kind", "identity"} or kind not in TRUST_KINDS \
            or not isinstance(signer["identity"], str):
        found.append(f"signer must be {{kind, identity}}, kind one of {', '.join(TRUST_KINDS)}, copied from the tool's "
                     "trust row")
        kind = None
    signature = entry["signature"]
    if not isinstance(signature, str):
        found.append("signature must be a string")
    elif kind in KEYED and not signature:
        what = "signed hash list" if kind == SIGNED_LIST else "detached signature"
        found.append(f"signer kind {kind} needs a signature address, the {what}'s https:// address")
    elif signature and not URL.fullmatch(signature):
        found.append(f"signature {signature!r} must be https://<host name>/<path>, with no port, user or query")
    artifacts = entry["artifacts"]
    if not isinstance(artifacts, list) or not artifacts:
        found.append("artifacts must be a list of one or more")
    else:
        names: set[str] = set()
        for index, artifact in enumerate(artifacts):
            found.extend(_artifact(index, artifact, _shape_of(kind, artifact), names))
        if kind == "registry_digest" and not (isinstance(artifacts[0], dict) and "ref" in artifacts[0]):
            # By its place and its key, not by its name: a file may be called image, and scripts/check_repo.py reads the first one.
            found.append("a tool pinned by an image digest names that image first among its artifacts")
    return found


def _date(text: str) -> bool:
    if not DATE.fullmatch(text):
        return False
    try:
        datetime.date.fromisoformat(text)
    except ValueError:
        return False
    return True


def _shape_of(kind: str | None, artifact: object) -> str | None:
    """What `artifact` must be in a lock whose signer is of `kind`: ARTIFACT_SHAPE's word, but a file where a lock of kind
    registry_digest names one with a file's keys, all of them and no other."""
    if kind == "registry_digest" and isinstance(artifact, dict) and frozenset(artifact) == FILE_KEYS:
        return "file"
    return ARTIFACT_SHAPE.get(kind or "")


def _artifact(index: int, artifact: object, shape: str | None, names: set[str]) -> list[str]:
    at = f"artifact {index + 1}"
    if not isinstance(artifact, dict):
        return [f"{at} must be an object"]
    name = artifact.get("name")
    if isinstance(name, str) and name:
        at = f"artifact {name}"
        if name in names:
            return [f"{at} is listed twice"]
        names.add(name)
    keys = frozenset(artifact)
    if shape == "file" or shape is None and keys == FILE_KEYS:
        return _file_artifact(at, artifact) if keys == FILE_KEYS else [f"{at} must hold exactly {', '.join(sorted(FILE_KEYS))}"]
    if shape == "module" or shape is None and keys == MODULE_KEYS:
        return _module_artifact(at, artifact) if keys == MODULE_KEYS else [f"{at} must hold exactly {', '.join(sorted(MODULE_KEYS))}"]
    if shape == "package" or shape is None and keys == PACKAGE_KEYS:
        if keys == PACKAGE_KEYS:
            return _package_artifact(at, artifact)
        return _file_artifact(at, artifact) if keys == FILE_KEYS else [
            f"{at} must hold exactly {', '.join(sorted(PACKAGE_KEYS))}, or for a file {', '.join(sorted(FILE_KEYS))}"]
    if shape == "image" or shape is None and keys == IMAGE_KEYS:
        return _image_artifact(at, artifact) if keys == IMAGE_KEYS else [f"{at} must hold exactly {', '.join(sorted(IMAGE_KEYS))}"]
    return [f"{at} must be a file, a module, an npm package or an image"]


def _file_artifact(at: str, artifact: dict[str, Any]) -> list[str]:
    found = []
    name, url, sha256, size = artifact["name"], artifact["url"], artifact["sha256"], artifact["size"]
    if not isinstance(name, str) or not FILE_NAME.fullmatch(name):
        found.append(f"{at}: name must be the file's name")
    match = URL.fullmatch(url) if isinstance(url, str) else None
    if match is None:
        found.append(f"{at}: url {url!r} must be https://<host name>/<path>, with no port, user or query")
    elif match["path"].rsplit("/", 1)[-1] != name:
        found.append(f"{at}: url must end in the file's name")
    if not isinstance(sha256, str) or not SHA256.fullmatch(sha256):
        found.append(f"{at}: sha256 must be 64 lower-case hexadecimal digits")
    # null: no byte count was recorded with the lock; the fetch caps the body at its own maximum either way.
    if size is not None and (type(size) is not int or not 0 < size <= MAX_SIZE):
        found.append(f"{at}: size must be a whole number of bytes above 0, or null, and at most {MAX_SIZE}")
    return found


def _module_artifact(at: str, artifact: dict[str, Any]) -> list[str]:
    found = []
    if artifact["name"] != "module":
        found.append(f"{at}: a Go module's name is module")
    if not isinstance(artifact["path"], str) or not MODULE_PATH.fullmatch(artifact["path"]):
        found.append(f"{at}: path must be a Go module path")
    if not isinstance(artifact["version"], str) or not MODULE_VERSION.fullmatch(artifact["version"]):
        found.append(f"{at}: version must be a Go module version, v<major>.<minor>.<patch>")
    if not isinstance(artifact["h1"], str) or not H1.fullmatch(artifact["h1"]):
        found.append(f"{at}: h1 must be the module's go.sum hash, h1:<base64 SHA-256>")
    return found


def _package_artifact(at: str, artifact: dict[str, Any]) -> list[str]:
    found = []
    match = NPM_TARBALL.fullmatch(artifact["url"]) if isinstance(artifact["url"], str) else None
    if match is None:
        found.append(f"{at}: url {artifact['url']!r} must be https://{NPM_HOST}/<package>/-/<file>.tgz")
    elif match["package"] != artifact["name"]:
        found.append(f"{at}: name must be the npm package its url names, {match['package']}")
    if not isinstance(artifact["integrity"], str) or not NPM_INTEGRITY.fullmatch(artifact["integrity"]):
        found.append(f"{at}: integrity must be one SHA-512 as npm writes it, sha512-<base64>")
    return found


def _image_artifact(at: str, artifact: dict[str, Any]) -> list[str]:
    found = []
    if artifact["name"] != "image":
        found.append(f"{at}: an image's name is image")
    if not isinstance(artifact["ref"], str) or not IMAGE_REF.fullmatch(artifact["ref"]):
        found.append(f"{at}: ref must be <registry>/<repository>:<tag>@sha256:<digest>")
    return found


def locked_folders(root: Path | None = None) -> dict[str, str]:
    """Each build folder that takes a tool lock, with the tool whose trust row it answers to: the catalog's wrapper
    folder of every tool with a trust row, then the folder of each of Knight's own builds (IN_HOUSE) with a trust row.
    Raises TrustRootError when the table cannot be read, and LockError when the catalog cannot, or when it names a tool
    as one of Knight's own builds is named, which would take that build's row and exemption by name."""
    repo = _repo(root)
    rows = trust_rows(repo)
    catalog = _catalog_tools(repo)
    taken = sorted(set(IN_HOUSE) & set(catalog)) if isinstance(catalog, dict) else []
    if taken:
        raise LockError(f"catalog/tools.yaml names {', '.join(taken)}, one of Knight's own builds (supply.IN_HOUSE), "
                        "which is no catalog tool; a catalog tool takes another name")
    found: dict[str, str] = {}
    for row in rows:
        entry = catalog.get(row.tool) if isinstance(catalog, dict) else None
        wrapper = entry.get("wrapper") if isinstance(entry, dict) else None
        if isinstance(wrapper, str) and FOLDER.fullmatch(wrapper.rstrip("/")):
            found[wrapper.rstrip("/")] = row.tool
    for row in rows:
        if row.tool in IN_HOUSE:
            found[IN_HOUSE[row.tool]["folder"]] = row.tool
    return found


def _catalog_tools(repo: Path) -> Any:
    """The `catalog.tools` mapping of catalog/tools.yaml in the checkout, as read; raises LockError when it cannot be."""
    try:
        return yaml.safe_load((repo / "catalog" / "tools.yaml").read_text(encoding="utf-8"))["catalog"]["tools"]
    except (OSError, UnicodeDecodeError, yaml.YAMLError, KeyError, TypeError) as exc:
        raise LockError(f"catalog/tools.yaml: cannot be read: {exc}") from exc


# What a lock or a Dockerfile in a folder that is no build folder's place gets (layout.strays): no check here would read it.
_STRAY_TEXT = ("stands where no build folder does, so nothing builds from it and no check reads it; a tool's folder stands in "
               "containers/, and one of Knight's own sandbox in sandbox/ by a name src/knight/layout.py lists")


def lock_problems(root: Path | None = None, today: datetime.date | None = None) -> list[str]:
    """Every problem with the tool locks in the checkout; empty when each folder that takes a lock holds one that
    reads, names its trust row's tool and signer and the pins its folder builds from, and no other folder holds one.
    Given `today`, any lock that came out inside its row's cooldown is one too (`cooldown`): a tool exempt by name's, an
    openpgp or openpgp_list tool's and a Go build's from source (kind gosumdb) alike."""
    repo = _repo(root)
    try:
        locked = locked_folders(repo)
        rows = {row.tool: row for row in trust_rows(repo)}
    except (TrustRootError, LockError) as exc:
        return [f"cannot check the tool locks: {exc}"]
    found: list[str] = []
    found.extend(f"{path}: {_STRAY_TEXT}" for path in sorted({*layout.strays(repo, LOCK), *layout.strays(repo)}))
    for name in layout.holding(repo, LOCK):
        if name in locked:
            continue
        found.append(f"{layout.place(name)}/{LOCK}: {name} has no trust row with a build folder in catalog/tools.yaml, so it takes "
                     "no tool lock")
        try:
            read_lock(name, repo)
        except LockError as exc:
            if _JUDGE_TEXT in str(exc):
                found.append(str(exc))
    for name, tool in sorted(locked.items()):
        try:
            entry = read_lock(name, repo)
        except LockError as exc:
            message = str(exc)
            if message == f"{layout.place(name)}/{LOCK}: missing":
                message += f"; {tool} has a trust row, so its build folder needs a tool lock"
            found.append(message)
            continue
        found.extend(pin_problems(packed.tree(repo, layout.place(name)), entry, rows[tool]))
        if today is not None and (early := cooldown(entry, rows[tool], today)) is not None:
            found.append(f"{layout.place(name)}/{LOCK}: {early}")
        # An installed Knight reads the package dates from its archive. An archive that cannot be read is listed here as a
        # problem, as pin_problems lists one.
        try:
            if today is not None and (early := npm_cooldown(packed.tree(repo, layout.place(name)), rows[tool], today)) is not None:
                found.append(f"{layout.place(name)}/{NPM_DATES}: {early}")
        except packed.PackedError as exc:
            found.append(f"{layout.place(name)}/{NPM_DATES}: {exc}")
    # The build folders with no lock of their own, Knight's own tools and a tool's second image, are read by the same words.
    for name in layout.holding(repo):
        if name not in locked:
            found.extend(unread_words(packed.tree(repo, layout.place(name))))
    return found


def pin_problems(path: packed.Tree, entry: dict[str, Any], row: TrustRow) -> list[str]:
    """Where a committed lock disagrees with its trust row or with the pins its build folder `path` builds from.

    The lock names its row's tool and signer, every address it names is on one of the row's hosts, and each artifact
    is the one the folder builds today: for openpgp and openpgp_list a file the Dockerfile copies from the verified
    artifacts, with no ADD fetching anything during the build; for gosumdb the module line of go.sum and go.mod, with one download from the
    Go module proxy alone, go.sum held unchanged across it, every other RUN sealed but a pinned Alpine package install
    (`_go_runs`), every base pinned by digest (`_digest_bases`) and nothing else fetched (`_fetches`); for registry_digest the
    Dockerfile's base, and each file the lock names beside it as for none; for pypi_hash a hash requirements.txt pins for the same version; and for none, an upstream that
    signs nothing, an ADD line that fetches the artifact's url checked against its SHA-256 (`_checked_adds`), with no
    RUN that fetches (`_fetches`) and every base pinned by digest (`_digest_bases`). A folder whose kind pins
    no signer identity is held by its pins alone, so for registry_digest and pypi_hash every base the Dockerfile builds
    from is pinned by digest (`_digest_bases`), the build fetches nothing of its own and runs no here-document
    (`_fetches`), and for pypi_hash the whole dependency tree installs through pip --require-hashes from a
    requirements.txt that pins every requirement by version and hash, or a wheel by address on a host of the row
    (`_hashed_tree`). For npm_lock the whole tree is what package-lock.json names, every package from the npm registry by
    one SHA-512 (`_npm_tree`), installed by one networked step in one exact form (`_npm_runs`), and every other file comes by a
    checked ADD, as for none.
    Whatever the kind, the Dockerfile holds nothing these checks would pass over (`unread_words`). These checks read the common forms of each instruction; they guard
    against drift, and review of the repository stays the control against a writer of the checkout.
    """
    shown = f"{layout.place(path.name)}/{LOCK}"
    found: list[str] = []
    if entry["tool"] != row.tool:
        found.append(f"{shown}: names tool {entry['tool']}, and its folder's trust row is {row.tool}'s")
    found.extend(unread_words(path))
    want = {"kind": row.kind, "identity": row.identity}
    if entry["signer"] != want:
        found.append(f"{shown}: signer is {_sorted(entry['signer'])}, and {row.tool}'s trust row pins {_sorted(want)}")
        return found
    if row.kind not in KEYED and entry["signature"]:
        found.append(f"{shown}: signer kind {row.kind} has no detached signature, so signature must be empty")
    addresses = [a["url"] for a in entry["artifacts"] if "url" in a] + ([entry["signature"]] if entry["signature"] else [])
    for address in addresses:
        match = URL.fullmatch(address)
        if match is not None and match["host"] not in row.hosts:
            found.append(f"{shown}: {match['host']} is not one of the hosts {row.tool}'s trust row names "
                         f"({', '.join(row.hosts) or 'none'})")
    try:
        if row.tool in ORDERED and not row.identity and (held := fingerprint(path, entry)) != ORDERED[row.tool]:
            found.append(f"{shown}: its fingerprint is {held}, and supply.ORDERED holds {row.tool} by {ORDERED[row.tool] or 'none'}")
        if row.kind in KEYED:
            found.extend(_copied(path, shown, entry) + _file_versions(shown, entry))
        elif row.kind == "gosumdb":
            found.extend(_modules(path, shown, entry) + _go_runs(path) + _digest_bases(path) + _fetches(path, go=True))
        elif row.kind == "registry_digest":
            # A lock that names files beside its image is held by kind none's rules for them, all of these: one checked ADD line a
            # file, no step with the network. One that names the image alone fetches nothing at build.
            beside = any("url" in a for a in entry["artifacts"])
            found.extend(_bases(path, shown, entry) + _digest_bases(path) + _fetches(path, adds_checked=beside)
                         + (_checked_adds(path, shown, entry) + _sealed_runs(path) if beside else []))
        elif row.kind == "pypi_hash":
            found.extend(_wheels(path, shown, entry) + _hashed_tree(path, row.hosts) + _digest_bases(path) + _fetches(path))
        elif row.kind == "npm_lock":
            found.extend(_npm_tree(path, shown, entry, row.hosts) + _npm_runs(path) + _checked_adds(path, shown, entry)
                         + _digest_bases(path) + _fetches(path, adds_checked=True))
        elif row.kind == "none":
            found.extend(_checked_adds(path, shown, entry) + _sealed_runs(path) + _digest_bases(path)
                         + _fetches(path, adds_checked=True))
    except (OSError, UnicodeDecodeError) as exc:
        found.append(f"{shown}: cannot read the pins in {path.name}: {exc}")
    return found


def _sorted(mapping: dict[str, Any]) -> dict[str, Any]:
    return dict(sorted(mapping.items()))


# The words an instruction of a build folder's Dockerfile begins with, all of them and in capitals. The checks here look at the
# lines that begin with a word they know, so any other word would pass unread: `ONBUILD` runs its step in a later stage, with
# the network, and `SHELL` names the program each RUN runs.
DOCKER_WORDS = ("ADD", "ARG", "CMD", "COPY", "ENTRYPOINT", "ENV", "FROM", "LABEL", "RUN", "USER", "WORKDIR")
# Every character but plain ASCII's printable ones, the line feed and the tab. Some others end a line for Python's splitlines and are
# part of it for Docker; some show as nothing or turn the line round in an editor; and some look like another letter, so the
# review these checks lean on would read a line that is not there. A list of the bad ones was never whole.
ODD_END = re.compile(r"[^\n\t -~]")
# What Docker takes out of a place, or out of the name of a stage or a file, before it uses it: quotes, backslashes, a second
# slash and a step to the folder itself. The checks read a place letter for letter and would read another one.
ODD_PLACE = re.compile(r"[\"'\\]|//|/\.(?:/|$)")


def unread_words(path: packed.Tree) -> list[str]:
    """What the Dockerfile at `path` holds that Docker acts on and a check of build folders would pass over, whatever signs the
    tool. Docker gives a file whose first lines name a frontend to another build program, and
    looks for that name behind a byte order mark, after a `#!` line and after `//` as well, so none of the three stands here,
    nor a parser directive. Each instruction begins with one of DOCKER_WORDS, and none takes a here-document, whose lines
    nothing here reads. No line ends for a check and not for Docker, which ends one at a line feed alone, and none ends in two
    backslashes, where the instruction goes on for one of the two alone. An instruction goes on by a backslash at the very end
    of its line and with no comment or empty line in between, which Docker drops and `_logical_lines` does not, and no comment
    ends in one, which Docker never carries on. Each word of a COPY, an ADD and a WORKDIR stands as
    Docker uses it (`_odd_places`)."""
    try:
        text = (path / "Dockerfile").read_bytes().decode("utf-8")
    except OSError:
        return []  # the checks of each kind, and the build itself, read the file too and say so
    except UnicodeDecodeError as exc:
        return [f"{layout.place(path.name)}/Dockerfile: is not UTF-8, so no check of build folders reads it: {exc}"]
    at, found, goes_on = f"{layout.place(path.name)}/Dockerfile", [], False
    first, whole = 0, ""
    if text.startswith("\ufeff"):
        found.append(f"{at}:1: begins with a byte order mark, which an editor does not show and Docker drops; write it without one")
        text = text[1:]
    if text.startswith("#!"):
        found.append(f"{at}:1: begins with #!, after which Docker still looks for the name of another build program")
    for number, line in enumerate(text.split("\n"), start=1):
        if match := ODD_END.search(line):
            found.append(f"{at}:{number}: holds the character U+{ord(match[0]):04X}; a build folder's Dockerfile holds plain ASCII "
                         "alone, with no control character but a line feed and a tab, since any other could end a line for this check and not for "
                         "Docker, show as nothing or look like another letter")
        # Docker lets spaces and tabs alone stand after the backslash.
        raw, end = line, line.rstrip(" \t")
        line = line.strip()
        if PARSER_DIRECTIVE.match(line):
            found.append(f"{at}:{number}: a parser directive names another build program or changes how the lines are read")
        if not line or line.startswith("#"):
            if goes_on:
                found.append(f"{at}:{number}: a comment or an empty line inside a continued instruction, which Docker drops and goes on after")
            if line.endswith("\\"):
                found.append(f"{at}:{number}: a comment that ends in a backslash, which would hide the next line from a check and not from Docker")
            continue
        if end.endswith("\\") and not raw.endswith("\\"):
            found.append(f"{at}:{number}: a blank after the backslash, where Docker goes on to the next line and a check would not")
        word = line.split()[0]
        if not goes_on and word not in DOCKER_WORDS:
            found.append(f"{at}:{number}: begins with {word!r}, which no check of build folders reads; an instruction begins with one of "
                         f"{', '.join(DOCKER_WORDS)}")
        if end.endswith("\\\\"):
            found.append(f"{at}:{number}: ends in two backslashes, and whether the instruction goes on is read in two ways")
        # Docker joins a continued line to the next with nothing between them.
        first, whole = (first, whole) if goes_on else (number, "")
        goes_on = end.endswith("\\")
        whole += end[:-1] if goes_on else end
        if not goes_on:
            found.extend(_odd_places(f"{at}:{first}", whole))
    return found + (_odd_places(f"{at}:{first}", whole) if goes_on else [])


def _odd_places(at: str, instruction: str) -> list[str]:
    """Each word of a COPY, an ADD or a WORKDIR that Docker would use in another form than it is written in: one with a quote or a
    backslash, which Docker takes out, or with `//` or `/./`, which it reads as one slash. The quotes of a JSON array around a
    COPY's or an ADD's words are the array's, and an address keeps the two slashes of its scheme. A RUN's flags are read too: they
    hold no quote and no backslash, nor a `$`, which Docker fills in there. A here-document of any of the
    three that take one is refused whole."""
    name, _, rest = instruction.strip().replace("\t", " ").partition(" ")
    if name in ("ADD", "COPY", "RUN") and "<<" in rest:
        return [f"{at}: {name} takes a here-document (<<), whose lines no check of build folders reads as part of it"]
    if name not in ("ADD", "COPY", "RUN", "WORKDIR"):
        return []
    words: list[str] = []
    rest = rest.strip()
    while name != "WORKDIR" and rest.startswith("--"):
        flag, _, rest = rest.partition(" ")
        words.append(flag)
        rest = rest.strip()
    if name == "RUN":
        return [f"{at}: RUN holds the flag {word!r}, whose quotes, backslashes and variables Docker reads and a check does not; write it out"
                for word in words if re.search(r"[\"'\\$]", word)]
    array = None
    if name != "WORKDIR" and rest.startswith("["):
        try:
            array = json.loads(rest)
        except ValueError:
            pass  # Docker reads it as plain words then, quotes and all
    words += array if isinstance(array, list) and all(isinstance(word, str) for word in array) else rest.split()
    return [f"{at}: {name} holds the word {word!r}, which Docker uses without its quotes, backslashes, second slashes and /./ "
            "steps, so a check would read another place; write the place itself"
            for word in words if ODD_PLACE.search(word.removeprefix("https://"))]


def _logical_lines(text: str) -> list[str]:
    """The lines of a Dockerfile or requirements file with each backslash continuation joined to the next line, with nothing in
    between, as Docker and pip join them, so a word cut over two lines is read whole. What else Docker carries on over is
    refused by `unread_words`, and a comment pip does not carry on by `_hashed_tree`."""
    return [" ".join(line.split()) for line in re.sub(r"\\\n", "", text).splitlines()]


# A file the build copies from the verified artifacts Knight places beside the Dockerfile (supply.fetch).
COPY_ARTIFACT = re.compile(r"COPY (?:--\S+ )*artifacts/(?P<name>\S+) \S+")
FROM_LINE = re.compile(r"FROM (?:--platform=\S+ )?(?P<ref>\S+)(?: AS (?P<stage>\S+))?", re.IGNORECASE)
# An image named by its digest, with or without a tag before it.
DIGEST_REF = re.compile(r"\S+@sha256:[0-9a-f]{64}")
# A pip install in a Dockerfile's RUN line, as pip, pip3 or python -m pip.
PIP_INSTALL = re.compile(r"\bpip3? install\b")
# The program of an exec-form RUN that is pip: pip, pip3 or pip3.12, by name or path. An exec-form RUN names pip
# too when it runs python -m pip, or hands a shell a pip install.
PIP_PROGRAM = re.compile(r"(?:\S*/)?pip[0-9.]*")
# The program of an exec-form RUN that is uv, by name or path: uv pip install takes pip's arguments, so an exec-form
# ["uv", "pip", ...] is held as pip is.
UV_PROGRAM = re.compile(r"(?:\S*/)?uv")
# What a build of a tool with no signer identity must never name in a RUN or ADD: an address, or a program that fetches.
FETCHES = re.compile(r"://|(?<![\w.-])(?:curl|wget|apt-get|apk)(?![\w.-])")
# A git address ADD fetches from, user@host:path.
GIT_ADDRESS = re.compile(r"[\w.-]+@[\w.-]+:\S*")


def _copied(path: packed.Tree, shown: str, entry: dict[str, Any]) -> list[str]:
    """A signed tool's build copies each artifact the host fetch verified, by its lock name, and fetches nothing."""
    lines = _logical_lines((path / "Dockerfile").read_text(encoding="utf-8"))
    copied = {m["name"] for line in lines if (m := COPY_ARTIFACT.fullmatch(line))}
    found = [f"{shown}: artifact {a['name']} is not a file {layout.place(path.name)}/Dockerfile copies from artifacts/"
             for a in entry["artifacts"] if a["name"] not in copied]
    for line in lines:
        words = line.split(" ")
        remote = [w for w in words[1:] if "://" in w] if words[0].upper() == "ADD" else []
        if remote:
            found.append(f"{layout.place(path.name)}/Dockerfile: ADD fetches {remote[0]} during the build; Knight fetches and "
                         "verifies each artifact on the host (supply.fetch) and the Dockerfile copies it from "
                         "artifacts/")
    return found


def _names_version(name: str, tool: str, version: str) -> bool:
    """A file name carries the lock's version right after the tool's name, as nmap-<version>.tar.bz2 does: the name
    starts with `<tool>-<version>` and a dot and a non-digit follow, so version 7 or 7.99 does not match the file of
    7.993 or 7.99.1, and a version that appears later in the name, as in nmap-7.80-1.src.rpm, does not match either."""
    return re.match(rf"{re.escape(tool)}-{re.escape(version)}\.[^0-9]", name) is not None


def _file_versions(shown: str, entry: dict[str, Any]) -> list[str]:
    """For an openpgp or openpgp_list lock, each artifact and the signature must carry the lock's version in its file
    name, as `_wheels` and `_bases` hold their kinds to the version, so the version the operator consents to on the screen
    is the one that is fetched, built and named in the manifest, every tool_set entry and the report (findings-C row
    14). A tool its upstream releases under another name carries that name (RELEASE_NAMES), and a signed hash list is
    named for the release alone, as `SIGNATURES-<version>.txt` is."""
    tool, version = RELEASE_NAMES.get(entry["tool"], entry["tool"]), entry["version"]
    found = [f"{shown}: artifact {a['name']} does not carry the lock's version {version} in its file name"
             for a in entry["artifacts"] if not _names_version(a["name"], tool, version)]
    signature = entry["signature"].rsplit("/", 1)[-1]
    if entry["signer"].get("kind") == SIGNED_LIST:
        if re.fullmatch(rf"[A-Za-z]+-{re.escape(version)}\.[a-z]+", signature) is None:
            found.append(f"{shown}: the signed hash list {signature} does not carry the lock's version {version} in its "
                         "file name")
    elif signature and not _names_version(signature, tool, version):
        found.append(f"{shown}: the detached signature {signature} does not carry the lock's version {version} in its "
                     "file name")
    return found


def _modules(path: packed.Tree, shown: str, entry: dict[str, Any]) -> list[str]:
    sums = set((path / "go.sum").read_text(encoding="utf-8").splitlines())
    mod = (path / "go.mod").read_text(encoding="utf-8")
    found = []
    for a in entry["artifacts"]:
        at = f"{shown}: artifact module {a['path']} {a['version']}"
        if f"{a['path']} {a['version']} {a['h1']}" not in sums:
            found.append(f"{at} is not a line of {layout.place(path.name)}/go.sum with {a['h1']}")
        if not re.search(rf"(?m)^\s*(?:require\s+)?{re.escape(a['path'])} {re.escape(a['version'])}(?:\s|$)", mod):
            found.append(f"{at} is not what {layout.place(path.name)}/go.mod requires")
        if a["version"] != "v" + entry["version"]:
            found.append(f"{at}: the lock's version {entry['version']} is not the module's")
    return found


def _bases(path: packed.Tree, shown: str, entry: dict[str, Any]) -> list[str]:
    bases = {m["ref"] for line in _logical_lines((path / "Dockerfile").read_text(encoding="utf-8"))
             if (m := FROM_LINE.fullmatch(line))}
    found = []
    for a in entry["artifacts"]:
        if "ref" not in a:
            continue  # a file beside the image: `_checked_adds` holds it
        if a["ref"] not in bases:
            found.append(f"{shown}: artifact image {a['ref']} is not a base {layout.place(path.name)}/Dockerfile builds from")
        match = IMAGE_REF.fullmatch(a["ref"])
        if match is not None and match["tag"] != entry["version"]:
            found.append(f"{shown}: version {entry['version']} is not the tag of the image it names, {match['tag']}")
    return found


def _digest_bases(path: packed.Tree) -> list[str]:
    """Every base the Dockerfile at `path` builds from, other than an earlier stage of the same file, is pinned by digest
    (@sha256): a tag alone lets the build pull another image under it. A base is what a FROM names, and what a
    COPY --from= or a RUN --mount= with from= names, since each of those reads an image when it names no stage."""
    stages: set[str] = set()
    count = 0
    found = []
    for line in _logical_lines((path / "Dockerfile").read_text(encoding="utf-8")):
        match = FROM_LINE.fullmatch(line)
        refs = [match["ref"]] if match is not None else _read_from(line)
        for ref in refs:
            earlier = ref.lower() in stages or (ref.isdigit() and int(ref) < count)
            if not earlier and not DIGEST_REF.fullmatch(ref):
                found.append(f"{layout.place(path.name)}/Dockerfile: base {ref} is not pinned by digest (@sha256), so the build can "
                             "pull another image under its tag")
        if match is not None:
            count += 1
            if match["stage"]:
                stages.add(match["stage"].lower())
    return found


def _read_from(line: str) -> list[str]:
    """What a COPY --from= or each RUN --mount= with from= on `line` reads, stage or image; empty for any other line. Docker reads
    a mount's key in either case of letters."""
    words = line.split(" ")
    flags = []
    for word in words[1:]:
        if not word.startswith("--"):
            break
        flags.append(word)
    if words[0].upper() == "COPY":
        return [w.removeprefix("--from=") for w in flags if w.startswith("--from=")]
    if words[0].upper() == "RUN":
        return [part.partition("=")[2] for w in flags if w.startswith("--mount=")
                for part in w.removeprefix("--mount=").split(",") if part.lower().startswith("from=")]
    return []


def _exec_form(line: str) -> list[str] | None:
    """The program and arguments of an exec-form RUN line, its flags passed over, or None for any other line."""
    words = line.split(" ")
    if words[0].upper() != "RUN":
        return None
    rest = line.split(" ", 1)[1] if len(words) > 1 else ""
    while rest.startswith("--"):
        rest = rest.split(" ", 1)[1] if " " in rest else ""
    if not rest.startswith("["):
        return None
    try:
        argv = json.loads(rest)
    except ValueError:
        return None
    return argv if isinstance(argv, list) and all(isinstance(a, str) for a in argv) else None


def _fetches(path: packed.Tree, *, adds_checked: bool = False, go: bool = False) -> list[str]:
    """A build of a tool with no signer identity fetches nothing of its own: no RUN or ADD line of the Dockerfile at
    `path` names an address or curl, wget, apt-get or apk, no ADD takes a git address, and no RUN takes a
    here-document, whose lines are not RUN lines and so would go unread. Its pinned base and its hashed requirements
    are all it pulls. With `adds_checked`, for an upstream that signs nothing (kind none), the ADD lines are
    `_checked_adds`'s to judge, and this reads the RUN lines alone. With `go`, for a Go build from source (kind
    gosumdb), an Alpine package install `_go_runs` lets through, every package pinned by version, and a sealed
    `apk del`, which removes packages and fetches nothing, are the RUN lines that may name apk."""
    found = []
    held = ("a Go build from source is held by go.sum and its one checked download" if go
            else "a tool with no signer identity is held by its pins alone")
    for line in _logical_lines((path / "Dockerfile").read_text(encoding="utf-8")):
        words = line.split(" ")
        if words[0].upper() not in (("RUN",) if adds_checked else ("RUN", "ADD")):
            continue
        if words[0].upper() == "RUN" and "<<" in line:
            # A here-document's body follows on lines of its own, which this check reads as other
            # instructions.
            found.append(f"{layout.place(path.name)}/Dockerfile: RUN takes a here-document (<<), whose lines the pin check does not "
                         f"read; {held}, so its build runs none: {line}")
        if go and (_pinned_apk(line) or _sealed_apk_del(line)):
            continue
        named = FETCHES.search(line)
        what = named.group(0) if named is not None else None
        if what is None and words[0].upper() == "ADD" and any(GIT_ADDRESS.fullmatch(w) for w in words[1:]):
            what = "a URL"
        if what is not None:
            found.append(f"{layout.place(path.name)}/Dockerfile: {words[0]} fetches during the build ({what}); {held}, "
                         f"so its build fetches nothing: {line}")
    return found


# The one ADD form a build folder whose upstream signs nothing (kind none) may hold: one HTTPS file, the SHA-256 the
# Docker build checks it against before it writes a byte into the image, and an absolute destination. BuildKit does
# not unpack a file it fetches by address, so the line fetches exactly the bytes the lock pins and nothing else.
CHECKED_ADD = re.compile(r"ADD --checksum=sha256:(?P<sha256>[0-9a-f]{64}) (?P<url>https://\S+) (?P<dest>/\S*)")


# A parser directive on a Dockerfile's first lines: `syntax` makes the build pull a frontend image by its own name, and
# `escape` moves the line continuation, so the lines this check reads would no longer be the instructions Docker runs.
PARSER_DIRECTIVE = re.compile(r"#\s*(syntax|escape|check)\s*=", re.IGNORECASE)
# The one RUN form a build folder whose upstream signs nothing may hold: the step has no network, so it can fetch
# nothing whatever its command names. The ADD lines are the only way a byte reaches the build.
SEALED_RUN = re.compile(r"RUN --network=none (?!--)\S.*")


def _sealed_runs(path: packed.Tree, networked: str | None = None) -> list[str]:
    """A build of a tool whose upstream signs nothing cannot fetch from a RUN step at all, rather than by a list of
    programs it must not name: every RUN line of the Dockerfile at `path` starts `RUN --network=none` and takes no other
    flag. No line is a parser directive, and no line ends in a backslash, since Docker drops a comment or an empty line
    inside a continued instruction and runs the next line as part of it, which `_logical_lines` would read as a new
    one. `networked` is the one line that may use the network, whole, for a
    kind that has such a step (npm_lock), whose own check holds it letter for letter (`_npm_runs`)."""
    by = "its checked ADD lines" if networked is None else f"its checked ADD lines and the one step `{networked}`"
    found = []
    raw = (path / "Dockerfile").read_text(encoding="utf-8").splitlines()
    for number, line in enumerate(raw, start=1):
        if PARSER_DIRECTIVE.match(line.strip()):
            found.append(f"{layout.place(path.name)}/Dockerfile:{number}: a parser directive changes what the build pulls or how its "
                         "lines are read; a tool whose upstream signs nothing takes none")
        if line.rstrip().endswith("\\"):
            found.append(f"{layout.place(path.name)}/Dockerfile:{number}: a continued line; a tool whose upstream signs nothing writes "
                         "each instruction on one line, so the check reads what Docker runs")
    for line in _logical_lines("\n".join(raw)):
        if line.split(" ")[0].upper() == "RUN" and line != networked and not SEALED_RUN.fullmatch(line):
            found.append(f"{layout.place(path.name)}/Dockerfile: a RUN without --network=none as its one flag; a tool whose upstream "
                         f"signs nothing fetches only by {by}: {line}")
    return found


# An npm tool (kind npm_lock) reaches the network in one step, in this one form: `npm ci` installs exactly what
# package-lock.json names and refuses a package.json that asks for anything else; no package's install script runs; and the
# packages the tool does not need are left out. `npm install` resolves versions of its own, so it is not this form. This is
# the one place a build of a tool with no signer identity may use the network in a RUN. containers/rea is the one folder that uses
# it, by the maintainer's order of 2026-12-27; a second needs a word of its own.
NPM_CI = "RUN npm ci --ignore-scripts --omit=dev --omit=optional --no-audit --no-fund"
NPM_COPY = "COPY package.json package-lock.json ./"
# Where the tree is installed: one folder of its own under /opt, so never a folder npm or the system reads.
NPM_WORKDIR = re.compile(r"WORKDIR /opt/[a-z0-9][a-z0-9._-]*")
# A program that installs packages or runs their scripts, wherever its name stands in a RUN: pnpm and npm-cli.js hold npm's.
NPM_PROGRAM = re.compile(r"npm|npx|node-gyp|corepack|yarn", re.IGNORECASE)
# Files npm reads its settings or its tree from in place of package-lock.json: a .npmrc can name another registry and turn
# scripts on, and npm-shrinkwrap.json wins over package-lock.json.
NPM_FILES_REFUSED = (".npmrc", "npm-shrinkwrap.json")
# The folder's own record of the day each package of its tree came out: by the package's place in package-lock.json, its version and
# that version's day, so a package that moves up does not keep the day of the one before it.
NPM_DATES = "package-dates.json"
NPM_PACKAGE_JSON = frozenset({"name", "version", "private", "dependencies"})
# The packages of an npm tool's tree that Knight installs at another version than the tool asks for, by tool: the version of the tool the
# line was written for, and each package with its one exact version. npm calls it `overrides` and takes it from package.json, which may hold
# it in no other case and must hold it in this one (`_npm_overruled`). With another version of the tool the line is refused, so somebody
# looks whether it is still needed. rea: REA 7.2.0, the newest of 2026-12-31, asks for ws at exactly 8.23.2, whose flaw
# GHSA-25qv-j4h4-x525 (a peer can keep it busy) was made public that day; 8.23.4, of 2026-12-18, is the first without it.
NPM_OVERRULED: dict[str, tuple[str, dict[str, str]]] = {"rea": ("7.2.0", {"ws": "8.23.4"})}
NPM_LOCK_KEYS = frozenset({"name", "version", "lockfileVersion", "requires", "packages"})
NPM_ROOT_KEYS = frozenset({"name", "version", "dependencies"})
# What an entry of the tree may say. hasShrinkwrap and _hasShrinkwrap are not here: with either, npm unpacks the package, reads
# the lock inside it and installs by that one in place of ours, after it has compared ours. inBundle and
# bundleDependencies say a package comes inside another's tarball and not by its own hash. Whoever makes the folder takes the
# mark out of the file npm writes, and the folder's README says so.
NPM_ENTRY_KEYS = frozenset({"name", "version", "resolved", "integrity", "license", "engines", "bin", "os", "cpu", "libc", "funding", "deprecated",
                            "dependencies", "optionalDependencies", "peerDependencies", "peerDependenciesMeta", "dev", "optional",
                            "devOptional", "peer", "hasInstallScript"})
# Where npm puts a package of the tree, as package-lock.json names it: node_modules/<name>, or that below another package's.
NPM_PLACE = re.compile(rf"(?:node_modules/{NPM_NAME}/)*node_modules/(?P<package>{NPM_NAME})")
# The keys under which an entry asks for other packages, and all a request may say: a plain range of versions, or npm:name@range, an
# alias. npm reads a tag, a file, a repository or an address there too.
NPM_ASKS = ("dependencies", "optionalDependencies", "peerDependencies")
_NPM_PART = r"(?:[0-9]+|[xX*])"
_NPM_VERSION = rf"(?:(?:[~^]|[<>]=?|=) ?)?v?{_NPM_PART}(?:\.{_NPM_PART}){{0,2}}(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?"
_NPM_SET = rf"{_NPM_VERSION}(?:(?: - | ){_NPM_VERSION})*"
# By one of these ends npm takes the whole request for a file, whatever stands before it.
NPM_RANGE = re.compile(rf"(?!.*\.(?i:tgz|tar\.gz|tar)\Z){_NPM_SET}(?: ?\|\| ?{_NPM_SET})*")
NPM_ALIAS = re.compile(rf"npm:(?P<package>{NPM_NAME})@(?P<range>.+)")


class _NpmStage:
    """A stage of an npm tool's Dockerfile so far: its working folder, None while nothing here says it; the places the tree npm
    checked stands in; and where anything else landed, with its line and whether it may be a whole folder."""

    def __init__(self, base: _NpmStage | None = None) -> None:
        self.here: str | None = base.here if base else None
        self.trees: set[str] = set(base.trees) if base else set()
        self.landed: list[tuple[str, bool, str]] = list(base.landed) if base else []


def _within(path: str, place: str) -> bool:
    return path == place or path.startswith(place.rstrip("/") + "/")


def _npm_places(shown: str, lines: list[str], step: int) -> list[str]:
    """Where the files of an npm tool's build may land, `step` the npm step's place in `lines`. A file of the folder
    lands under /opt/knight alone, the two files npm reads aside, and nothing else lands there; what a stage takes from under or
    above another's /opt/knight goes to /opt/knight too. Nothing but the tree itself lands on, in or above a place the tree
    stands in, in any stage and in any order. So that each place can be read, no COPY, ADD or WORKDIR holds a variable, no line
    with --from holds a pattern, and a relative place follows a WORKDIR of the file's own, since an image may set one that
    nothing here reads. A sealed step that copies or unpacks a file is not read, and review stays the control there."""
    found: list[str] = []
    stages: dict[str, _NpmStage] = {}
    now, count, own_stage = _NpmStage(), 0, max((n for n in range(step) if FROM_LINE.fullmatch(lines[n])), default=0)

    def at(place: str) -> str | None:
        return None if now.here is None and not place.startswith("/") else posixpath.normpath(posixpath.join(now.here or "/", place))

    for number, line in enumerate(lines):
        words = line.split(" ")
        if base := FROM_LINE.fullmatch(line):
            now = _NpmStage(stages.get(base["ref"].lower()))
            stages[str(count)] = stages[(base["stage"] or str(count)).lower()] = now
            count += 1
        elif words[0] == "WORKDIR":
            now.here = None if "$" in line else at(" ".join(words[1:]))
        elif number == step and now.here is not None:
            now.trees.add(now.here)
        elif words[0] in ("COPY", "ADD") and not (line == NPM_COPY and own_stage < number < step):
            flags = [word for word in words[1:] if word.startswith("--")]
            args = _exec_form("RUN" + line[len(words[0]):]) or [word for word in words[1:] if not word.startswith("--")]
            taken = next((flag.removeprefix("--from=").lower() for flag in flags if flag.startswith("--from=")), None)
            into = at(args[-1]) if len(args) > 1 else None
            if into is None or "$" in line or any(flag.split("=")[0] == "--parents" for flag in flags) or taken is not None and any(mark in line for mark in "*?["):
                found.append(f"{shown}: where this lands cannot be read; an npm tool's build writes out each file and place, relative to no "
                             f"folder but a WORKDIR of its own: {line}")
                continue
            stage = stages.get(taken) if taken is not None else None
            for source in args[:-1]:
                path = posixpath.normpath(posixpath.join("/", source))
                lands = posixpath.join(into, posixpath.basename(path)) if args[-1].endswith("/") and taken is None else into
                mine = "://" not in source if taken is None else stage is not None and (_within(path, "/opt/knight") or _within("/opt/knight", path))
                if mine != _within(lands, "/opt/knight"):
                    found.append(f"{shown}: a file of the folder lands under /opt/knight alone, and nothing else does: {line}")
                # The tree, or a part of it, moves on with its place.
                trees = stage.trees if stage is not None else set()
                moved = {posixpath.normpath(posixpath.join(into, posixpath.relpath(tree, path))) for tree in trees if _within(tree, path)}
                moved |= {into} if any(_within(path, tree) for tree in trees) else set()
                now.trees |= moved
                if not moved:
                    now.landed.append((lands, taken is not None, line))
    # The last stage holds what the ones it starts from hold, so a line is said once.
    laid = [line for stage in stages.values() for lands, whole, line in stage.landed for tree in stage.trees if _within(lands, tree) or whole and _within(tree, lands)]
    return found + [f"{shown}: lands on the tree npm checked: {line}" for line in dict.fromkeys(laid)]


def _under(path: packed.Tree) -> list[tuple[str, ...]]:
    """Every file and folder below a build folder, by the parts of its path there, in order: the same for a clone's folder and for the
    one an installed Knight holds in its archive, which names files alone."""
    if isinstance(path, packed.Packed):
        return sorted({parts[:n] for parts in path.files() for n in range(1, len(parts) + 1)})
    return sorted(file.relative_to(path).parts for file in path.rglob("*"))


def _npm_runs(path: packed.Tree) -> list[str]:
    """An npm tool's build gives the network to one step alone: exactly one `NPM_CI`, every other RUN sealed
    (`_sealed_runs`) and naming no `NPM_PROGRAM`, since a sealed `npm rebuild` runs the very scripts the one step held back. Up to that step its stage holds an image pinned by digest, one WORKDIR of its own under /opt and `NPM_COPY`,
    and nothing else: an ENV, a copied file or a step before it could move the registry or turn install scripts on, and an
    earlier stage could carry any of them in. After it nothing lands on the tree npm checked (`_npm_places`).

    What the pinned base itself sets, an ENV or an npmrc of its own, is not read: its digest fixes it, and whoever pins it
    looks. A script of the folder that a sealed step runs could still change the tree, so review stays the control."""
    shown = f"{layout.place(path.name)}/Dockerfile"
    found = _sealed_runs(path, NPM_CI)
    lines = [line for line in _logical_lines((path / "Dockerfile").read_text(encoding="utf-8")) if line and not line.startswith("#")]
    steps = [number for number, line in enumerate(lines) if line == NPM_CI]
    if len(steps) != 1:
        found.append(f"{shown}: holds {len(steps)} `{NPM_CI}` lines; an npm tool installs once, what package-lock.json names, and "
                     "nothing else it runs reaches the network")
        return found
    if (path / "Dockerfile").read_bytes().split(b"\n").count(NPM_CI.encode()) != 1:
        found.append(f"{shown}: the npm step must be `{NPM_CI}` letter for letter, on a line of its own")
    found.extend(f"{shown}: a RUN beside the npm step names {match[0]}, which could run the scripts that step holds back or add a package: {line}"
                 for number, line in enumerate(lines) if number != steps[0] and line.split(" ")[0].upper() == "RUN" and (match := NPM_PROGRAM.search(line)))
    found.extend(_npm_places(shown, lines, steps[0]))
    start = max((n for n in range(steps[0]) if FROM_LINE.fullmatch(lines[n])), default=0)
    stage = lines[start:steps[0]]
    base = FROM_LINE.fullmatch(stage[0]) if stage else None
    if base is None or not DIGEST_REF.fullmatch(base["ref"]):
        found.append(f"{shown}: the npm step's stage does not start from an image pinned by digest; a stage built on an earlier "
                     f"one takes on settings this check does not read: {stage[0] if stage else ''}")
    if stage[1:].count(NPM_COPY) != 1:
        found.append(f"{shown}: holds {stage[1:].count(NPM_COPY)} `{NPM_COPY}` lines before the npm step in its stage, and must hold one")
    if sum(NPM_WORKDIR.fullmatch(line) is not None for line in stage[1:]) != 1:
        found.append(f"{shown}: the npm step's stage names one WORKDIR before the step, a folder of its own right under /opt")
    found.extend(f"{shown}: before the npm step its stage holds a line that could move what npm reads; it holds only that WORKDIR and "
                 f"`{NPM_COPY}`: {line}" for line in stage[1:] if line != NPM_COPY and not NPM_WORKDIR.fullmatch(line))
    return found


def _npm_json(path: packed.Tree, found: list[str]) -> dict[str, Any]:
    """The JSON object in the folder's file at `path`, or {} with the problem added to `found`, an empty object among
    them, since a caller reads {} as told of. A name given twice is refused, since npm takes one of the two and a reader may see the other."""
    shown = f"{layout.place(path.parent.name)}/{path.name}"
    try:
        doc = json.loads(path.read_bytes().decode("utf-8"), object_pairs_hook=_no_duplicates, parse_constant=_no_constant)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        found.append(f"{shown}: cannot be read as JSON: {exc}")
        return {}
    if not isinstance(doc, dict) or not doc:
        found.append(f"{shown}: must be one JSON object, and not an empty one")
        return {}
    return doc


def _npm_tree(path: packed.Tree, shown: str, entry: dict[str, Any], hosts: tuple[str, ...]) -> list[str]:
    """The whole tree npm installs in the folder at `path` is held by hash: package.json asks for the tool alone at the lock's
    one version, and for another version of a package below it where NPM_OVERRULED says so, and every package of package-lock.json, installed or left out, comes from the npm registry, which the trust
    row names, by the address of its own name and version and by one SHA-512, which `npm ci` checks. No package is a link, a
    folder or a git address, or asks for one, and none that is installed asks to run an install script. The one package tool.lock names is
    the tree's own entry for the tool.

    The folder holds the day each package came out too (`_npm_dates`), since tool.lock's release date is the tool's alone."""
    found: list[str] = []
    for parts in _under(path):
        last, inside = parts[-1].lower(), "/".join(parts)
        if last in NPM_FILES_REFUSED:
            found.append(f"{layout.place(path.name)}/{inside}: npm reads its settings or its tree from this file in place of "
                         "package-lock.json, so the folder of an npm tool holds none")
        if last == "node_modules" or last.endswith((".tgz", ".tar.gz")):
            found.append(f"{layout.place(path.name)}/{inside}: a package kept in the folder, which package-lock.json does not hold by hash; "
                         "every package of an npm tool comes by the one step")
    if NPM_HOST not in hosts:
        found.append(f"{shown}: an npm tool installs from {NPM_HOST}, and {entry['tool']}'s trust row does not name it")
    own = [a for a in entry["artifacts"] if "integrity" in a]
    if len(own) != 1:
        return [*found, f"{shown}: names {len(own)} npm packages, and must name one, the tool's own; the rest of its tree is "
                        "package-lock.json's"]
    wanted, asked = own[0], {own[0]["name"]: entry["version"]}
    package, lock = _npm_json(path / "package.json", found), _npm_json(path / "package-lock.json", found)
    found.extend(_npm_overruled(path, entry, package, lock))
    if package and (not set(package) - {"overrides"} <= NPM_PACKAGE_JSON or package.get("private") is not True or package.get("dependencies") != asked):
        found.append(f"{layout.place(path.name)}/package.json: must be private and ask for {wanted['name']} at exactly {entry['version']} and nothing "
                     f"else, with no key but {', '.join(sorted(NPM_PACKAGE_JSON))}")
    if not lock:
        return found
    at = f"{layout.place(path.name)}/package-lock.json"
    packages = lock.get("packages")
    if not set(lock) <= NPM_LOCK_KEYS or lock.get("lockfileVersion") != 3 or not isinstance(packages, dict):
        return [*found, f"{at}: must be npm's lock version 3, with no key but {', '.join(sorted(NPM_LOCK_KEYS))}"]
    root = packages.get("")
    if not isinstance(root, dict) or not set(root) <= NPM_ROOT_KEYS or root.get("dependencies") != asked:
        found.append(f"{at}: its root must ask for {wanted['name']} at exactly {entry['version']} and nothing else, as package.json does")
    for place, one in packages.items():
        if place:
            found.extend(f"{at}: {place}: {why}" for why in _npm_entry(place, one, packages))
    dates = _npm_dates(path, found)
    if dates and dates.get(f"node_modules/{wanted['name']}") != entry["released"]:
        found.append(f"{layout.place(path.name)}/{NPM_DATES}: gives {wanted['name']} another day than {shown}, {entry['released']}")
    held = packages.get(f"node_modules/{wanted['name']}")
    if not isinstance(held, dict) or (held.get("version"), held.get("resolved"), held.get("integrity")) != (
            entry["version"], wanted["url"], wanted["integrity"]):
        found.append(f"{shown}: artifact {wanted['name']} is not the package {at} installs under that name, by version, address and SHA-512")
    return found


def _npm_dates(path: packed.Tree, found: list[str]) -> dict[str, str]:
    """The day each package of the tree came out, by its place in package-lock.json, from the folder's `NPM_DATES`; {} with the
    problem added to `found` when the file is not there or does not name every package of the lock, those left out too, and no
    more, each with the version the lock installs and that version's day. A person writes them from the registry when the folder is made: npm checks no date, and nor does Knight,
    which holds the newest to the trust row's cooldown (`npm_cooldown`)."""
    shown, before = f"{layout.place(path.name)}/{NPM_DATES}", len(found)
    if not (path / NPM_DATES).is_file():
        found.append(f"{shown}: missing; it gives the day each package of package-lock.json came out, so that none is newer than the "
                     "trust row's cooldown lets in")
        return {}
    dates, lock = _npm_json(path / NPM_DATES, found), _npm_json(path / "package-lock.json", [])
    packages = lock.get("packages")
    places = {place for place in packages if place} if isinstance(packages, dict) else set()
    found.extend(f"{shown}: gives no day for {place}" for place in sorted(places - set(dates)))
    found.extend(f"{shown}: names {place}, which package-lock.json does not" for place in sorted(set(dates) - places))
    days: dict[str, str] = {}
    for place, one in dates.items():
        if not isinstance(one, dict) or set(one) != {"version", "day"}:
            found.append(f"{shown}: {place}: must hold exactly version and day")
            continue
        held = packages.get(place) if isinstance(packages, dict) else None
        if isinstance(held, dict) and one["version"] != held.get("version"):
            found.append(f"{shown}: {place}: gives the day of version {one['version']!r}, and package-lock.json installs {held.get('version')!r}; "
                         "read the day of that one from the registry")
        try:
            if not isinstance(one["day"], str) or datetime.date.fromisoformat(one["day"]).isoformat() != one["day"]:
                raise ValueError
            days[place] = one["day"]
        except ValueError:
            found.append(f"{shown}: {place}: {one['day']!r} is not a day written YYYY-MM-DD")
    return days if len(found) == before else {}


def npm_cooldown(path: packed.Tree, row: TrustRow, today: datetime.date) -> str | None:
    """Why the folder at `path` of an npm tool may not be built on `today`: its newest package came out inside the trust row's
    cooldown, or its dates cannot be read; None otherwise, and for any other kind. A thief who takes a package over publishes
    a new version, and the days of the cooldown are when that is found."""
    if row.kind != "npm_lock":
        return None
    found: list[str] = []
    dates = _npm_dates(path, found)
    if not dates:
        return f"{row.tool}: the days its packages came out cannot be read: " + "; ".join(found or ["none is named"])
    place, day = max(dates.items(), key=lambda one: (one[1], one[0]))
    if (today - datetime.date.fromisoformat(day)).days < row.cooldown_days:
        ends = datetime.date.fromisoformat(day) + datetime.timedelta(days=row.cooldown_days)
        return (f"{row.tool}'s package {place} came out on {day}, under the {row.cooldown_days}-day cooldown its trust row sets; "
                f"the tool can be built from {ends}")
    return None


def _npm_stands(place: str, name: str, packages: Mapping[str, object]) -> object:
    """The entry that answers a request for `name` by the package at `place`: the nearest one, inside it first and then beside each
    package it stands in, as npm and Node look. None when the lock holds none."""
    while place:
        if (one := packages.get(f"{place}/node_modules/{name}")) is not None:
            return one
        place = place.rpartition("/node_modules/")[0]
    return packages.get(f"node_modules/{name}")


def _npm_overruled(path: packed.Tree, entry: dict[str, Any], package: dict[str, Any], lock: dict[str, Any]) -> list[str]:
    """What is wrong with the `overrides` of the npm tool's package.json: it holds exactly what NPM_OVERRULED says for this tool at this
    version, and nothing when that says nothing, and the lock installs each package it names at that version wherever it stands, under another name too."""
    if not package:
        return []
    shown, (version, wanted) = layout.place(path.name), NPM_OVERRULED.get(entry["tool"], (entry["version"], {}))
    if version != entry["version"]:
        return [f"{shown}: supply.NPM_OVERRULED was written for {entry['tool']} {version}, and the lock installs {entry['version']}: see whether "
                "that one still needs it, then write the line anew or take it out"]
    if package.get("overrides", {}) != wanted or ("overrides" in package) != bool(wanted):
        return [f"{shown}/package.json: its overrides are not exactly what supply.NPM_OVERRULED holds for {entry['tool']}, {wanted or 'none'}; "
                "a package at another version than the tool asks for wants its line there"]
    packages = lock.get("packages")
    stands = {name: [one.get("version") for place, one in packages.items() if isinstance(one, dict) and name in (one.get("name"), place.rpartition("node_modules/")[2])]
              for name in wanted} if isinstance(packages, dict) else {}
    return [f"{shown}/package-lock.json: installs {name} at {', '.join(map(str, held)) or 'no version'}, and supply.NPM_OVERRULED holds it at {wanted[name]}"
            for name, held in stands.items() if not held or set(held) != {wanted[name]}]


def _npm_requests(place: str, one: Mapping[str, Any], packages: Mapping[str, object]) -> list[str]:
    """Each request of the package at `place` that npm could answer by something the lock does not hold.

    npm ci walks the whole lock before it installs. A request the lock's package does not answer it answers itself: it fetches
    what the request names and puts that in the place, with no hash asked, and then holds the tree to the lock by version alone. An
    address is answered by that very address and an alias by the package it names. So a request says a plain range, which only the
    registry answers and by another version, and that npm refuses; or an alias of the package that stands there. The packages the
    build leaves out are held too, since npm walks them all the same."""
    found = []
    for key in NPM_ASKS:
        asks = one.get(key, {})
        if not isinstance(asks, dict):
            found.append(f"{key} is not an object of names and ranges")
            continue
        for name, asked in asks.items():
            if not re.fullmatch(NPM_NAME, name):
                found.append(f"asks for {name!r}, which is no package's name")
                continue
            if isinstance(asked, str) and NPM_RANGE.fullmatch(asked):
                continue
            alias = NPM_ALIAS.fullmatch(asked) if isinstance(asked, str) else None
            stands = _npm_stands(place, name, packages) if alias else None
            if alias and NPM_RANGE.fullmatch(alias["range"]) and isinstance(stands, dict) and stands.get("name", name) == alias["package"]:
                continue
            found.append(f"asks for {name} by {asked!r}, which is neither a plain range of versions nor an alias of the package that stands there; "
                         "npm would fetch what it names and ask for no hash")
    return found


def _npm_entry(place: str, one: object, packages: Mapping[str, object]) -> list[str]:
    """Each way one package of package-lock.json is not a registry tarball held by one SHA-512, brings a tree of its own, asks for
    something the lock does not hold (`_npm_requests`), or would run a script. An entry that calls itself optional and asks for a script is taken at its word: no script runs either
    way, so a tool that needs it would only fail to work."""
    where = NPM_PLACE.fullmatch(place)
    if where is None or not isinstance(one, dict):
        return ["is not a package npm installs under node_modules"]
    if "link" in one:
        return ["is a link, not a package held by hash"]
    found = []
    if odd := sorted(set(one) - NPM_ENTRY_KEYS):
        found.append(f"holds {', '.join(odd)}, and an entry holds only keys Knight knows; with hasShrinkwrap npm would install by the "
                     "lock inside the package in place of this one, so that mark is taken out")
    # An alias installs a package under another name, and the entry then says whose it is. A package that asks for it by that
    # name holds it to it, so no entry stands under a name nobody gave it.
    if "name" in one and one["name"] != where["package"] and not any(
            isinstance(asks := other.get(key), dict) and re.match(rf"npm:{re.escape(str(one['name']))}(?:@|\Z)", str(asks.get(where["package"], "")))
            for other in packages.values() if isinstance(other, dict) for key in NPM_ASKS):
        found.append(f"calls itself {one['name']}, and no package of the lock asks for npm:{one['name']} under the name {where['package']}")
    name, version, resolved = one.get("name", where["package"]), one.get("version"), one.get("resolved")
    match = NPM_TARBALL.fullmatch(resolved) if isinstance(resolved, str) else None
    if match is None:
        found.append(f"resolved {resolved!r} is not the address of a package on {NPM_HOST}")
    elif not isinstance(name, str) or match["package"] != name or match["file"] != f"{name.rsplit('/', 1)[-1]}-{version}":
        found.append(f"resolved {resolved} is not the address of {name} {version}")
    if not isinstance(one.get("integrity"), str) or not NPM_INTEGRITY.fullmatch(one["integrity"]):
        found.append("integrity is not exactly one SHA-512, so npm would check it by less or by nothing")
    if one.get("hasInstallScript") and not any(one.get(flag) is True for flag in ("dev", "optional", "devOptional")):
        found.append("asks to run a script as it is installed, and the build runs none, so it would not work as published")
    return found + _npm_requests(place, one, packages)


# A Go build from source (kind gosumdb) reaches the network in one Go step: the download of every module go.mod names,
# each checked against go.sum, from the Go module proxy alone, the host the trust row names, so nothing falls back to a
# fetch from a module's own host (direct). Before it the stage keeps the committed go.sum aside, and right after it a
# sealed step holds the image's go.sum to that copy and checks every downloaded module against it, so the offline
# build reads exactly the committed sums.
GO_DOWNLOAD = "RUN go mod download"
GO_SUM_KEPT = "COPY go.sum /knight/go.sum"
GO_SUM_CHECK = "RUN --network=none cmp go.sum /knight/go.sum && go mod verify"
GO_PROXY = "https://proxy.golang.org"
# An Alpine package a networked install step of a Go build from source may install, named with its exact version; such
# steps are the only other ones with the network, and naabu has two. apk checks each package against the signing keys
# of the base image, which is pinned by digest.
APK_PINNED = re.compile(r"[a-z0-9][a-z0-9._+-]*=[0-9][0-9A-Za-z._+~-]*")


def _pinned_apk(line: str) -> bool:
    """`line` is an exec-form RUN with no flag of its own that runs `apk add --no-cache`, with at most `--upgrade` beside
    it and one or more packages, each pinned by version (`APK_PINNED`)."""
    if not line.startswith("RUN ["):
        return False
    argv = _exec_form(line)
    if argv is None or argv[:3] != ["apk", "add", "--no-cache"]:
        return False
    packages = [arg for arg in argv[3:] if arg != "--upgrade"]
    return bool(packages) and argv[3:].count("--upgrade") <= 1 and all(APK_PINNED.fullmatch(arg) for arg in packages)


def _sealed_apk_del(line: str) -> bool:
    """`line` is a sealed exec-form RUN of `apk del`, which removes packages and fetches nothing."""
    if not line.startswith("RUN --network=none ["):
        return False
    argv = _exec_form(line)
    return argv is not None and argv[:2] == ["apk", "del"] and not any("://" in arg for arg in argv)


def _go_runs(path: packed.Tree) -> list[str]:
    """A Go build from source (kind gosumdb) gives the network to one step alone, as kind none gives it to none
    (`_sealed_runs`): exactly one `GO_DOWNLOAD`, whose stage keeps the committed go.sum aside (`GO_SUM_KEPT`) and sets
    `GOPROXY` to the module proxy alone (`GO_PROXY`) by ENV before it, and which `GO_SUM_CHECK` follows at once. Every
    other RUN starts `RUN --network=none` and takes no other flag, but an Alpine package install whose every package is
    pinned by version (`_pinned_apk`), which naabu's build needs for its C library and the image it runs in. Up to
    the download its stage holds only the lines `_go_stage` allows, and after it sets none of `GO_ENV_REFUSED`
    (`_go_env`). No line is a parser directive or ends in a backslash, for the reasons `_sealed_runs` gives."""
    shown = f"{layout.place(path.name)}/Dockerfile"
    found = []
    raw = (path / "Dockerfile").read_text(encoding="utf-8").splitlines()
    for number, line in enumerate(raw, start=1):
        if PARSER_DIRECTIVE.match(line.strip()):
            found.append(f"{shown}:{number}: a parser directive changes what the build pulls or how its lines are read; "
                         "a Go build from source takes none")
        if line.rstrip().endswith("\\"):
            found.append(f"{shown}:{number}: a continued line; a Go build from source writes each instruction on one "
                         "line, so the check reads what Docker runs")
    lines = [line for line in _logical_lines("\n".join(raw)) if line and not line.startswith("#")]
    downloads = [number for number, line in enumerate(lines) if line == GO_DOWNLOAD]
    if len(downloads) != 1:
        found.append(f"{shown}: holds {len(downloads)} `{GO_DOWNLOAD}` lines; a Go build from source downloads once, "
                     "every module go.mod names, and nothing else it runs reaches the network")
    for line in lines:
        if line.split(" ")[0].upper() == "RUN" and line != GO_DOWNLOAD and not SEALED_RUN.fullmatch(line) \
                and not _pinned_apk(line):
            found.append(f"{shown}: a RUN with the network that is neither the one `go mod download` nor an Alpine "
                         f"package install pinned by version; every other step runs with --network=none as its one "
                         f"flag: {line}")
    if len(downloads) == 1:
        at = downloads[0]
        stage = lines[max((n for n in range(at) if FROM_LINE.fullmatch(lines[n])), default=0):at]
        if GO_SUM_KEPT not in stage:
            found.append(f"{shown}: no `{GO_SUM_KEPT}` before the download in its stage, so nothing keeps the committed "
                         "go.sum to hold the image's to")
        proxies = [word.removeprefix("GOPROXY=") for line in stage if line.split(" ")[0].upper() == "ENV"
                   for word in line.split(" ")[1:] if word.startswith("GOPROXY=")]
        proxy = proxies[-1] if proxies else None
        if proxy != GO_PROXY:
            found.append(f"{shown}: the download's GOPROXY is {proxy or 'unset, so Go falls back to a direct fetch'}, "
                         f"not {GO_PROXY} alone, the one host of the trust row the build fetches from")
        if lines[at + 1:at + 2] != [GO_SUM_CHECK]:
            found.append(f"{shown}: the step after `go mod download` is not `{GO_SUM_CHECK}`, so nothing holds go.sum "
                         "unchanged across the download and checks every module against it")
        start = max((n for n in range(at) if FROM_LINE.fullmatch(lines[n])), default=0)
        end = next((n for n in range(at + 1, len(lines)) if FROM_LINE.fullmatch(lines[n])), len(lines))
        found.extend(_go_stage(shown, lines[start:at]))
        found.extend(_go_env(shown, lines[at + 1:end]))
    return found


# The lines the download's stage holds before the download.
# A list of the variables to refuse let other ways to set where Go fetches modules
# through: `go env -w` in a sealed step, a copy of the file Go reads its settings from, a `SHELL`, a quoted name, a stage
# built on an earlier one, or another value in the one `GOFLAGS`. So the stage is held to the lines a Go build from source
# needs before its download instead: a FROM naming an image by digest, a WORKDIR, these two copies, Alpine packages
# pinned by version (`_pinned_apk`) and one ENV line that sets each of these settings once, to one of its values.
GO_STAGE_COPIES = ("COPY go.mod go.sum ./", GO_SUM_KEPT)
GO_STAGE_ENV = {"CGO_ENABLED": ("0", "1"), "GOFLAGS": ("-mod=readonly",), "GOTOOLCHAIN": ("local",),
                "GOPROXY": (GO_PROXY,)}
GO_STAGE_NEEDED = ("GOFLAGS", "GOTOOLCHAIN", "GOPROXY")
GO_STAGE_SETTINGS = ", ".join(f"{name}={' or '.join(values)}" for name, values in GO_STAGE_ENV.items())
# What changes where Go fetches a module or how it checks one. After the download its stage sets none of these: the
# network is sealed there, so none of them could fetch a module. Before it `_go_stage` lets the download's ENV line set
# only `GOPROXY` and `GOFLAGS` of them, each to the one value `GO_STAGE_ENV` holds, so that line stays the one place a
# Go build from source sets them.
GO_ENV_REFUSED = ("GOPROXY", "GOFLAGS", "GONOPROXY", "GOPRIVATE", "GONOSUMDB", "GOSUMDB", "GOINSECURE", "GOENV")


def _go_stage(shown: str, stage: list[str]) -> list[str]:
    """Each way the download's stage, from its FROM up to the download, holds a line `GO_STAGE_COPIES`,
    `GO_STAGE_ENV` and `_pinned_apk` do not allow, or its one ENV line leaves a setting of `GO_STAGE_NEEDED` unset."""
    found = []
    base = FROM_LINE.fullmatch(stage[0]) if stage else None
    if base is None or not DIGEST_REF.fullmatch(base["ref"]):
        found.append(f"{shown}: the download's stage does not start from an image pinned by digest; a stage built on "
                     f"an earlier one takes on settings this check does not read: {stage[0] if stage else ''}")
    envs = [line for line in stage[1:] if line.split(" ")[0].upper() == "ENV"]
    for line in stage[1:]:
        if line.split(" ")[0].upper() not in ("ENV", "WORKDIR") and line not in GO_STAGE_COPIES and not _pinned_apk(line):
            found.append(f"{shown}: before the download its stage holds a line a Go build from source does not need "
                         f"there; it holds only a WORKDIR, `{GO_STAGE_COPIES[0]}`, `{GO_SUM_KEPT}`, Alpine packages "
                         f"pinned by version and one ENV line: {line}")
    found.extend(f"{shown}: before the download its stage holds a second ENV line; a Go build from source sets its "
                 f"module settings in one: {line}" for line in envs[1:])
    if not envs:
        found.append(f"{shown}: before the download its stage holds no ENV line, so nothing sets "
                     f"{', '.join(GO_STAGE_NEEDED)}")
        return found
    names = []
    for word in envs[0].split(" ")[1:]:
        name, equals, value = word.partition("=")
        if not equals or value not in GO_STAGE_ENV.get(name, ()) or name in names:
            found.append(f"{shown}: the download's ENV line holds `{word}`; it sets each of {GO_STAGE_SETTINGS} once "
                         f"and nothing else: {envs[0]}")
        names.append(name)
    found.extend(f"{shown}: the download's ENV line does not set {name}: {envs[0]}"
                 for name in GO_STAGE_NEEDED if name not in names)
    return found


def _env_settings(line: str) -> list[str]:
    """The name of each variable an ENV or `ARG` instruction sets. ENV's other form, `ENV name value`, sets one variable
    to the rest of the line; `ARG` sets build arguments, which a RUN sees as variables too."""
    keyword, _, rest = line.partition(" ")
    words = rest.split()
    if keyword.upper() not in ("ENV", "ARG") or not words:
        return []
    if keyword.upper() == "ENV" and "=" not in words[0]:
        return [words[0]]
    return [word.split("=", 1)[0] for word in words]


def _go_env(shown: str, after: list[str]) -> list[str]:
    """Each ENV or `ARG` line of the download's stage after the download that sets one of `GO_ENV_REFUSED`."""
    return [f"{shown}: after the download its stage sets {name}, which moves where Go fetches modules or how it checks "
            f"them; a Go build from source sets none of {', '.join(GO_ENV_REFUSED)} after its download: {line}"
            for line in after for name in _env_settings(line) if name in GO_ENV_REFUSED]


def _checked_adds(path: packed.Tree, shown: str, entry: dict[str, Any]) -> list[str]:
    """A build of a tool whose upstream signs nothing fetches each lock artifact once, by an ADD line of
    `CHECKED_ADD`'s form naming that artifact's url and SHA-256, and fetches nothing else: every ADD line is of that
    form and names an artifact of the lock, and every artifact has exactly one such line. With `_fetches` over the RUN
    lines and `_digest_bases`, the lock's hashes and the base digests are then all the build pulls, and the Docker build
    itself refuses a file whose bytes differ from the hash on its line."""
    pinned = {(a["url"], a["sha256"]): a["name"] for a in entry["artifacts"] if "url" in a and "sha256" in a}
    seen: dict[tuple[str, str], int] = {}
    found = []
    for line in _logical_lines((path / "Dockerfile").read_text(encoding="utf-8")):
        if line.split(" ")[0].upper() != "ADD":
            continue
        match = CHECKED_ADD.fullmatch(line)
        if match is None:
            found.append(f"{layout.place(path.name)}/Dockerfile: an ADD that is not one HTTPS file with --checksum=sha256 and an "
                         f"absolute destination; a tool whose upstream signs nothing fetches only that way: {line}")
            continue
        key = (match["url"], match["sha256"])
        if key not in pinned:
            found.append(f"{layout.place(path.name)}/Dockerfile: ADD fetches {match['url']} with a SHA-256 no artifact of {shown} "
                         "pins for that address")
            continue
        seen[key] = seen.get(key, 0) + 1
    for key, name in sorted(pinned.items(), key=lambda item: item[1]):
        if seen.get(key, 0) != 1:
            found.append(f"{shown}: artifact {name} is fetched by {seen.get(key, 0)} ADD lines of {layout.place(path.name)}/Dockerfile "
                         "naming its url and SHA-256, and must be by exactly one")
    return found


def _hashed_tree(path: packed.Tree, hosts: tuple[str, ...] = ()) -> list[str]:
    """The whole dependency tree of the folder at `path` is held by hash: each requirement line of requirements.txt is
    name==version and a --hash=sha256 for each file, nothing else, and each pip install in the Dockerfile runs with
    --require-hashes and -r requirements.txt, so pip refuses any file, and any dependency, the file does not pin.

    A line may instead name one wheel by its address, as `_direct_wheel` holds it, on one of `hosts`, the tool's trust
    row's hosts: garak takes PyTorch's CPU build that way, which PyPI does not serve. A name==version line may carry
    one marker before its hashes, platform_machine == "x86_64" or "aarch64", and no other, and only when the folder's
    overrides.txt names that line, name, version and marker, on a line of its own: PyRIT's base2048 has no Linux arm64
    wheel and installs on x86_64 alone (containers/pyrit/overrides.txt).

    No comment line of either file ends in a backslash: pip ends the line there, and `_logical_lines` would take the next one,
    a requirement, into the comment."""
    found = [f"{layout.place(path.name)}/{file}:{number}: a comment that ends in a backslash, which would hide the next line from this check and not from pip"
             for file in ("requirements.txt", "overrides.txt") if (path / file).is_file()
             for number, line in enumerate((path / file).read_text(encoding="utf-8").splitlines(), start=1)
             if line.lstrip().startswith("#") and line.rstrip().endswith("\\")]
    machines: set[tuple[str, str]] = set()
    overrides = path / "overrides.txt"
    named = set(_logical_lines(overrides.read_text(encoding="utf-8"))) if overrides.is_file() else set()
    for line in _logical_lines((path / "requirements.txt").read_text(encoding="utf-8")):
        words = line.split(" ")
        if not words[0] or words[0].startswith("#"):
            continue
        if words[1:2] == ["@"]:
            if not _direct_wheel(line, hosts, machines):
                found.append(f"{layout.place(path.name)}/requirements.txt: {words[0]} names a wheel by its address, and such a line "
                             "must name one wheel of that name on a host the tool's trust row names, with one "
                             '--hash=sha256 and a platform_machine == "x86_64" or "aarch64" marker for the wheel\'s '
                             "own architecture, once for each architecture")
            continue
        marked = " ".join(words[1:5]) in MACHINE_MARKERS
        if marked and " ".join(words[:5]) not in named:
            found.append(f"{layout.place(path.name)}/requirements.txt: {words[0]} carries a platform_machine marker that "
                         f"{layout.place(path.name)}/overrides.txt does not name on a line of its own, and a requirement installs on "
                         "one architecture only by such a line")
            continue
        rest = words[5:] if marked else words[1:]
        hashes = [w for w in rest if w.startswith("--hash=sha256:") and SHA256.fullmatch(w.removeprefix("--hash=sha256:"))]
        if REQUIREMENT.fullmatch(words[0]) is None or not hashes or len(hashes) != len(rest):
            found.append(f"{layout.place(path.name)}/requirements.txt: {words[0]} is not pinned by version and hash (name==version and "
                         "a --hash=sha256 for each file, nothing else on the line), so pip --require-hashes does not "
                         "hold the whole dependency tree")
    commands = []
    for line in _logical_lines((path / "Dockerfile").read_text(encoding="utf-8")):
        argv = _exec_form(line)
        if argv and (PIP_PROGRAM.fullmatch(argv[0]) or argv[1:3] == ["-m", "pip"]
                     or (UV_PROGRAM.fullmatch(argv[0]) and argv[1:2] == ["pip"])
                     or any(PIP_INSTALL.search(a) for a in argv)):
            # An exec-form RUN that names pip runs it with no shell, and pip installs what its arguments name.
            commands.append(" ".join(["RUN", *argv]))
            continue
        commands.extend(part.strip() for part in re.split(r"&&|\|\||;|\|", line) if PIP_INSTALL.search(part))
    if not commands:
        found.append(f"{layout.place(path.name)}/Dockerfile: no pip install from requirements.txt, so nothing holds the dependency tree "
                     "to its hashes")
    for command in commands:
        words = command.split()
        if "--require-hashes" not in words or not any(a == "-r" and b.endswith("requirements.txt")
                                                       for a, b in zip(words, words[1:], strict=False)):
            found.append(f"{layout.place(path.name)}/Dockerfile: pip installs without --require-hashes -r requirements.txt, so the "
                         f"dependency tree is not held to the hashes requirements.txt pins: {command}")
    return found


REQUIREMENT = re.compile(r"(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[A-Za-z0-9,._-]*\])?==(?P<version>\S+)")
# The one marker a name==version line may carry, for one architecture, as a requirements file writes it.
MACHINE_MARKERS = ('; platform_machine == "x86_64"', '; platform_machine == "aarch64"')
# A requirement line that names one wheel by its HTTPS address in place of name==version: the wheel file, the one hash
# pip checks it against, and the marker that picks the line on one architecture. The only escape the address may hold
# is %2B, the plus sign of a local version such as 2.15.0+cpu.
ADDRESS_PART = r"(?:[A-Za-z0-9._~-]|%2B)+"
DIRECT_WHEEL = re.compile(rf"(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*) @ https://(?P<host>{HOST_NAME.pattern})/"
                          rf"(?:{ADDRESS_PART}/)*(?P<file>{ADDRESS_PART}\.whl) "
                          r'; platform_machine == "(?P<machine>x86_64|aarch64)" --hash=sha256:[0-9a-f]{64}')


def _direct_wheel(line: str, hosts: tuple[str, ...], machines: set[tuple[str, str]]) -> bool:
    """`line` names one wheel by its address on one of `hosts`, a wheel of the line's own name built for the
    architecture its marker names, with one hash, and no earlier line of `machines` named that name and architecture.
    The address and its hash hold the file as name==version and its hashes do; pip takes the line only on that
    architecture, so each one gets the wheel built for it."""
    match = DIRECT_WHEEL.fullmatch(line)
    if match is None or match["host"] not in hosts:
        return False
    file = match["file"].replace("%2B", "+")
    wheel = WHEEL.fullmatch(file)
    if wheel is None or _normal(wheel["dist"]) != _normal(match["name"]) or not file.endswith(f"_{match['machine']}.whl"):
        return False
    key = (_normal(match["name"]), match["machine"])
    if key in machines:
        return False
    machines.add(key)
    return True


def _normal(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _wheels(path: packed.Tree, shown: str, entry: dict[str, Any]) -> list[str]:
    pinned: dict[tuple[str, str], set[str]] = {}
    for line in _logical_lines((path / "requirements.txt").read_text(encoding="utf-8")):
        words = line.split(" ")
        match = REQUIREMENT.fullmatch(words[0]) if words and not words[0].startswith("#") else None
        if match is not None:
            hashes = {w.removeprefix("--hash=sha256:") for w in words[1:] if w.startswith("--hash=sha256:")}
            pinned[(_normal(match["name"]), match["version"])] = hashes
    found = []
    for a in entry["artifacts"]:
        wheel = WHEEL.fullmatch(a["name"])
        if wheel is None:
            found.append(f"{shown}: artifact {a['name']} is not a wheel; pip installs wheels only (--only-binary)")
            continue
        if wheel["version"] != entry["version"]:
            found.append(f"{shown}: artifact {a['name']} is not version {entry['version']}, the lock's")
        if a["sha256"] not in pinned.get((_normal(wheel["dist"]), wheel["version"]), set()):
            found.append(f"{shown}: artifact {a['name']} is not a hash {layout.place(path.name)}/requirements.txt pins for "
                         f"{wheel['dist']}=={wheel['version']}")
    return found


# --- the machine lock ----------------------------------------------------------------------------------------------
#
# The committed tool.lock is the repository tier, the version Knight's CI tested. A machine lock row names the version
# installed on this machine instead, the latest verified one. The machine lock is one file in
# the pinned Knight home, `machine_lock_path`, a JSON object of tool to lock entry, owner-only in an owner-only folder.
# `effective_lock` gives a folder's row as canonical lock bytes, and images.source_sha256 hashes and builds the folder
# as if its tool.lock held them, so `build:<folder>@<hash>`, and with it exec_sha256, names the installed version and
# `knight-exec/1` is unchanged (launch plan D3, option A). A machine lock Knight cannot trust refuses every call to a
# third-party tool, naming the file. A folder with no tool.lock never reads it, so its hash never moves.

TOOLS = "tools"
MACHINE_LOCK = "lock.json"
# The largest machine lock read, one mebibyte; a handful of rows is a few kilobytes.
MAX_MACHINE_LOCK = 1 << 20


class MachineLockError(LockError):
    """The machine lock in the Knight home is unsafe, cannot be read, or holds a row Knight refuses."""


def machine_lock_path() -> Path:
    """`<Knight home>/tools/lock.json`, under the home `paths.home` pins, and nowhere else."""
    # Imported here: the repository checker loads this module without the package's dependencies.
    from knight import paths

    return paths.home() / TOOLS / MACHINE_LOCK


def machine_lock() -> dict[str, dict[str, Any]]:
    """Each row of the machine lock, by tool; empty when there is no machine lock.

    While an install that was cut off between its writes has left its record (`install_record_path`), the rows are
    the record's, the ones that install was writing, so the machine lock and the manifest are read as one.

    Raises MachineLockError, naming the file, when it is a symbolic link or not a regular file, when it or its folder
    is not the user's own and owner-only, or when it is not a JSON object of tool to `knight-tool-lock/1` entry, each
    listed under the tool it names.
    """
    pending = _pending()
    if pending is not None:
        return pending[1]
    path = machine_lock_path()
    doc = _read_private(path, "the machine lock", MachineLockError)
    return {} if doc is None else _machine_rows(path, doc)


def _read_private(path: Path, what: str, error: type[LockError]) -> object:
    """The JSON document in the owner-only file `path`, or None when there is none; `what` names it in each refusal,
    raised as `error`: a link, not a regular file, not the user's own and owner-only, in a folder others can write,
    over MAX_MACHINE_LOCK bytes, or not JSON with each key once."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise error(f"{what} {path} cannot be read: {exc}") from exc
    if stat.S_ISLNK(info.st_mode):
        raise error(f"{what} {path} is a symbolic link; it must be a regular file Knight wrote, "
                    "so remove it and run knight tools install")
    _private_folder(path, what, error)
    try:
        # No link is followed and a pipe never blocks the read.
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise error(f"{what} {path} cannot be read: {exc}") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise error(f"{what} {path} is not a regular file; remove it and run knight tools install")
        if info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise error(f"{what} {path} is not owner-only (mode {stat.S_IMODE(info.st_mode):o}): another user could "
                        "change what Knight builds or runs, so remove it and run knight tools install")
        data = b""
        while len(data) <= MAX_MACHINE_LOCK:
            chunk = os.read(fd, MAX_MACHINE_LOCK + 1 - len(data))
            if not chunk:
                break
            data += chunk
    except OSError as exc:
        raise error(f"{what} {path} cannot be read: {exc}") from exc
    finally:
        os.close(fd)
    if len(data) > MAX_MACHINE_LOCK:
        raise error(f"{what} {path} is over {MAX_MACHINE_LOCK} bytes")
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=_no_duplicates, parse_constant=_no_constant)
    except (UnicodeDecodeError, ValueError) as exc:
        raise error(f"{what} {path} is not JSON: {exc}") from exc


def _private_folder(path: Path, what: str, error: type[LockError]) -> None:
    """Refuse a file whose folder is a link, or not the user's own and closed to other users' writes."""
    folder = path.parent
    try:
        info = os.lstat(folder)
    except OSError as exc:
        raise error(f"{what} {path} cannot be read: {exc}") from exc
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
        raise error(f"{what} {path} sits in {folder}, which is a link, not the user's own, or "
                    "writable by other users, so another user could replace it; make the folder owner-only")


def _machine_rows(path: Path | str, doc: object) -> dict[str, dict[str, Any]]:
    """The rows of a machine lock, checked; raises MachineLockError naming `path` on the first problem."""
    if not isinstance(doc, dict):
        raise MachineLockError(f"the machine lock {path} must be one JSON object of tool to lock entry")
    rows: dict[str, dict[str, Any]] = {}
    for tool, entry in doc.items():
        if not isinstance(entry, dict):
            raise MachineLockError(f"the machine lock {path}: the row listed under {tool} is not a lock entry")
        found = _lock_shape(entry)
        if found:
            raise MachineLockError(f"the machine lock {path}: the row listed under {tool}: " + "; ".join(found))
        if entry["tool"] != tool:
            raise MachineLockError(f"the machine lock {path}: a row is listed under {tool} and names tool "
                                   f"{entry['tool']}; each row is listed under the tool it names")
        rows[tool] = entry
    return rows


def write_machine_lock(rows: dict[str, dict[str, Any]]) -> None:
    """Replace the machine lock with `rows`, each checked as `machine_lock` reads it, in an owner-only folder
    (paths.private_dir) through an owner-only temp file that takes the name only once it is flushed
    (paths.replace_private)."""
    from knight import paths

    path = machine_lock_path()
    checked = _machine_rows(path, rows)
    paths.private_dir(path.parent)
    paths.replace_private(path, canonical_lock_bytes(checked))


def effective_lock(folder: str, root: Path | None = None) -> bytes | None:
    """The bytes the context Knight hashes and builds for build folder `folder` holds in place of its tool.lock: the
    machine lock's row for the tool the folder's committed lock names, as canonical lock bytes, or None to keep the
    committed file.

    A folder with no tool.lock is None without reading the machine lock. Raises MachineLockError when the machine lock
    cannot be trusted (`machine_lock`) or when the row names another folder, and LockError when the committed lock
    cannot be read while the machine lock holds rows.
    """
    committed = layout.folder(folder, _repo(root)) / LOCK
    if not FOLDER.fullmatch(folder) or not (committed.is_symlink() or committed.exists()):
        return None
    rows = machine_lock()
    if not rows:
        return None
    tool = read_lock(folder, root)["tool"]
    row = rows.get(tool)
    if row is None:
        return None
    if row["folder"] != folder:
        raise MachineLockError(f"the machine lock {machine_lock_path()}: the {tool} row names folder {row['folder']}, "
                               f"and {tool}'s committed lock sits in {folder}; remove the row and run knight tools "
                               "install")
    return canonical_lock_bytes(row)


def moved_locks(root: Path | None = None) -> dict[str, str]:
    """Each build folder, with its tool, whose machine lock row is at the repository tier and is not the checkout's
    tool.lock: a pull moved the committed lock, and the row knight tools install wrote stays in force
    (`effective_lock`) until the next install writes the new one. knight doctor and knight tools scan name each one;
    nothing refuses on it.

    Raises TrustRootError and LockError as `locked_folders`, `machine_lock` and `read_lock` do."""
    rows = machine_lock()
    if not rows:
        return {}
    moved = {}
    for name, tool in locked_folders(root).items():
        row = rows.get(tool)
        if row is not None and row["tier"] == "repo" and lock_sha256(row) != lock_sha256(read_lock(name, root)):
            moved[name] = tool
    return moved


def moved_notice(tool: str) -> str:
    """What knight doctor and knight tools scan say of a tool `moved_locks` names."""
    return f"the checkout's lock for {tool} moved; run knight tools install"


# --- the verified fetch --------------------------------------------------------------------------------------------
#
# `fetch` gets a lock's artifacts from the tool's official source and keeps each one only once it verifies. It reaches
# only HTTPS hosts the trust row names, redirects included, through a TLS context built from the pinned certificate
# bundle alone (trust.chosen_context, TLS 1.3), and has no handler for any other scheme. Every body has a size cap, every socket a
# timeout, and nothing runs in the background: gpgv runs to its end inside the call. For an OpenPGP row the detached
# signature must verify with the system gpgv against the pinned key alone, and the good signature's primary key must be
# the row's fingerprint; then, for every kind, the artifact's SHA-256 must equal the lock's. Only then does the file
# take its name, `artifact_path(sha256)`, owner-only in the Knight home. A refusal removes what it wrote and leaves
# every artifact kept earlier as it was.
#
# At the repository tier only nmap's tarball is fetched on the host. naabu's module comes through the pinned Go
# builder, which checks it against go.sum, whose h1: line the lock names (`pin_problems`), so its fetch keeps nothing.
# A row that pins no identity (nobody has confirmed what its upstream signs) refuses, as does a Sigstore row
# until a verifier is approved.

ARTIFACTS = "artifacts"
# The largest artifact a fetch keeps, 256 mebibytes, whatever the lock says; nmap's tarball is about 13.
MAX_ARTIFACT = 256 << 20
# The largest detached signature a fetch reads, 64 kibibytes.
MAX_SIGNATURE = 64 << 10
# Seconds each socket operation of a fetch, and gpgv, may take.
FETCH_SECONDS = 60
MAX_REDIRECTS = 5
CHUNK = 1 << 20
# How many bytes of a refused file its refusal shows: enough to tell an error page from an archive.
BEGINS = 16
# Seconds the whole second look at a refused file may take, however slowly the address answers (`_asked_again`).
LOOK_SECONDS = 60
# What Docker's builder says of a file whose SHA-256 is not the one its ADD --checksum line pins.
SUM_REFUSED = re.compile(r"digest mismatch sha256:(?P<got>[0-9a-f]{64}): sha256:(?P<pinned>[0-9a-f]{64})")
# gpgv status keywords that refuse a signature whatever else the run printed. PLAINTEXT means the signature file
# carried signed data of its own, so what verified may be that data and not the artifact named beside it.
REFUSING_STATUS = frozenset({"BADSIG", "ERRSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG", "NO_PUBKEY", "KEYEXPIRED",
                             "KEYREVOKED", "FAILURE", "NODATA", "UNEXPECTED", "BADARMOR", "PLAINTEXT"})
# Where Knight looks for gpgv, in this order: the system's own, then Homebrew's on Apple silicon and on Intel Macs.
# PATH is never searched, so a gpgv put earlier on PATH cannot answer for a signature. Homebrew's folders are writable
# by the user who installed it, so on a Mac this keeps out a program that can only change the environment, and no more.
GPGV_PATHS = ("/usr/bin/gpgv", "/opt/homebrew/bin/gpgv", "/usr/local/bin/gpgv")
ARMOR_BEGIN = b"-----BEGIN PGP PUBLIC KEY BLOCK-----"
ARMOR_END = b"-----END PGP PUBLIC KEY BLOCK-----"


class FetchError(Exception):
    """An artifact was not fetched, or did not verify, so nothing was kept."""


class VerifyError(FetchError):
    """An artifact was fetched and did not verify, or could not be checked, so nothing was kept."""


def artifact_path(sha256: str) -> Path:
    """`<Knight home>/tools/artifacts/<sha256>`: where a verified artifact is kept, named by its SHA-256."""
    if not SHA256.fullmatch(sha256):
        raise FetchError(f"{sha256!r} is not a SHA-256, 64 lower-case hexadecimal digits")
    return machine_lock_path().parent / ARTIFACTS / sha256


class Fetched(dict[str, Path]):
    """What fetch kept, by name, and `links`: for each host the fetch reached, each distinct thing that host's TLS links
    agreed, in tlsfacts' words, `{"host": ..., "tls": ...}` sorted by host, at most MAX_LINKS.
    A link is recorded, never refused for what the host speaks; the TLS 1.3 floor of a host Knight chooses is
    trust.chosen_context's."""

    def __init__(self, kept: dict[str, Path] | None = None, links: tuple[dict[str, Any], ...] = ()) -> None:
        super().__init__(kept or {})
        self.links = tuple(links)


def fetch(entry: dict[str, Any], row: TrustRow, *, today: datetime.date | None = None) -> Fetched:
    """Fetch the artifacts of lock `entry` from their official source, verify each under trust `row`, and keep them.

    Returns each kept artifact's name with its path, `artifact_path(sha256)`, with the links the fetch reached
    (Fetched.links); empty when the tool's artifacts are not fetched on the host. `today` (by default the date in Coordinated Universal Time) is what the row's cooldown is
    counted to. Raises FetchError, having kept nothing, when the lock or the row breaks a rule, the release is younger
    than the cooldown, an address or a redirect leaves the row's hosts or HTTPS, a body is over its cap, gpgv is
    missing or does not report a good signature from the pinned key, or a SHA-256 differs from the lock's.
    """
    files = _fetchable(entry, row, today or datetime.datetime.now(datetime.UTC).date())
    if not files:
        return Fetched()

    def owner_only() -> Path:
        from knight import paths

        folder = artifact_path(files[0]["sha256"]).parent
        paths.private_dir(folder)
        _owner_only_folder(folder)
        return folder

    return _verified(files, entry, row, owner_only, lambda artifact: artifact_path(artifact["sha256"]))


def gpgv_path() -> str | None:
    """The first of GPGV_PATHS that is an executable regular file, or None."""
    for path in GPGV_PATHS:
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return None


def _verified(files: list[dict[str, Any]], entry: dict[str, Any], row: TrustRow, prepare: Callable[[], Path],
              place: Callable[[dict[str, Any]], Path]) -> Fetched:
    """Download `files` into temp files in the folder `prepare` makes and returns once the signature is in hand, verify
    each, and only then give each its name, `place(artifact)`; on any refusal remove every temp file and keep nothing.
    """
    if gpgv_path() is None:
        raise VerifyError(f"{row.tool}: gpgv is not installed at any of {', '.join(GPGV_PATHS)}, so the signature on "
                         f"{row.tool}'s release cannot be checked; install GnuPG's gpgv and run knight doctor")
    # Imported here: the repository checker loads this module without the package's dependencies.
    from knight import paths, trust

    try:
        # A release host is one a trust row pins, a host Knight chooses, so the fetch takes TLS 1.3.
        opener = _opener(row, trust.chosen_context())
    except trust.TrustError as exc:
        raise FetchError(f"{row.tool}: no TLS context from the pinned certificate bundle: {exc}") from exc
    signature = _download_bytes(opener, entry["signature"], MAX_SIGNATURE, f"{row.tool}'s signature")
    folder = prepare()
    temps: list[Path] = []
    try:
        for artifact in files:
            if row.kind == SIGNED_LIST:
                # The list names the file's hash or it does not, whatever the bytes are: asked before they are fetched,
                # and verify_sha256 below holds the bytes to that same hash.
                verify_openpgp_list(signature, artifact, row)
            temp = _download_file(opener, artifact, folder, row.tool)
            temps.append(temp)
            if row.kind != SIGNED_LIST:
                verify_openpgp(signature, temp, row)
            verify_sha256(temp, artifact["sha256"], f"{row.tool} artifact {artifact['name']}")
        kept: dict[str, Path] = {}
        for artifact, temp in zip(files, temps, strict=True):
            path = place(artifact)
            os.replace(temp, path)
            kept[artifact["name"]] = path
        paths.fsync_dir(folder)
        return Fetched(kept, _links(opener))
    finally:
        for temp in temps:
            temp.unlink(missing_ok=True)


def stage(folder: str, lock: bytes, workdir: Path, *, root: Path | None = None,
          today: datetime.date | None = None) -> Path:
    """A build context for build folder `folder` at `workdir/<folder>`: a copy of the checkout's folder whose tool.lock
    holds `lock`, with each artifact the lock names fetched and verified as `fetch` verifies it and kept in the copy as
    `artifacts/<name>`, the path the folder's Dockerfile copies, and, for a folder whose image carries the in-image wrapper
    (images.WRAPPED), the wrapper tree at `wrapper/` (images.stage_wrapper). Returns the context.

    It writes in `workdir` alone, never in the Knight home or the checkout (`root`, by default the gate's root), so the
    daily freshness scan (scripts/tool_freshness.py) builds the verified version and leaves no state behind. Raises
    FetchError, having removed the copy, when `lock` cannot be read or names another folder, its tool has no trust
    row, the folder cannot be copied, the wrapper tree cannot be staged (a symbolic link in it included), or `fetch` would
    refuse it, a row that pins no identity included.
    """
    # Imported here: images imports this module.
    from knight import images

    shown = f"{layout.place(folder)}/{LOCK}"
    if not FOLDER.fullmatch(folder):
        raise FetchError(f"{shown}: {folder!r} is not one build folder name")
    repo = _repo(root)
    try:
        entry = parse_lock(lock, shown)
        rows = {row.tool: row for row in trust_rows(repo)}
    except (LockError, TrustRootError) as exc:
        raise FetchError(str(exc)) from exc
    if entry["folder"] != folder:
        raise FetchError(f"{shown}: names folder {entry['folder']}, and it is staged for {folder}")
    row = rows.get(entry["tool"])
    if row is None:
        raise FetchError(f"{shown}: {entry['tool']} has no trust row, so nothing its lock names can be verified")
    files = _fetchable(entry, row, today or datetime.datetime.now(datetime.UTC).date())
    context = workdir / folder
    if context.is_symlink() or context.exists():
        raise FetchError(f"cannot stage {folder}: {context} already exists")
    if (link := layout.linked(folder, repo)) is not None:
        raise FetchError(f"cannot stage {folder}: {link} is a symbolic link; a build folder is a real folder in the repository")
    try:
        # Links are copied as links, as images._build copies a folder, so a link never brings in a file outside it.
        packed.copy(packed.tree(repo, layout.place(folder)), context)
        # The copied tool.lock is unlinked first, so a link planted in its place is never written through.
        (context / LOCK).unlink(missing_ok=True)
        with open(context / LOCK, "xb") as out:
            out.write(lock)
    except OSError as exc:
        shutil.rmtree(context, ignore_errors=True)
        raise FetchError(f"cannot copy build folder {folder} to stage it: {exc}") from exc
    try:
        # A folder whose image carries the in-image wrapper gets the wrapper tree at the path its Dockerfile copies,
        # through the one helper images._build uses too; the tree goes into no lock.
        images.stage_wrapper(folder, repo, context)
    except images.ImageError as exc:
        shutil.rmtree(context, ignore_errors=True)
        raise FetchError(str(exc)) from exc
    if not files:
        return context
    artifacts = context / ARTIFACTS

    def fresh() -> Path:
        try:
            # A folder that already holds an artifacts folder refuses: only verified files take that path.
            artifacts.mkdir(mode=0o700)
        except OSError as exc:
            raise FetchError(f"cannot stage {folder}'s artifacts in {artifacts}: {exc}") from exc
        return artifacts

    try:
        _verified(files, entry, row, fresh, lambda artifact: artifacts / artifact["name"])
    except BaseException:
        shutil.rmtree(context, ignore_errors=True)
        raise
    return context


def cooldown(entry: dict[str, Any], row: TrustRow, today: datetime.date) -> str | None:
    """Why lock `entry` came out too recently on `today` for its trust row's cooldown, or None. fetch refuses such a
    lock, of kind openpgp, openpgp_list or gosumdb, and so do the install of a tool exempt by name, which fetches nothing, and
    scripts/check_repo.py for every lock."""
    released = datetime.date.fromisoformat(entry["released"])
    if (today - released).days < row.cooldown_days:
        return (f"{row.tool} {entry['version']} came out on {released}, under the {row.cooldown_days}-day cooldown its "
                f"trust row sets; it can be fetched from {released + datetime.timedelta(days=row.cooldown_days)}")
    return None


def _fetchable(entry: dict[str, Any], row: TrustRow, today: datetime.date) -> list[dict[str, Any]]:
    """The file artifacts of `entry` to fetch on the host, once the lock and the row allow a fetch at all."""
    found = _lock_shape(entry)
    if found:
        raise FetchError(f"{row.tool}: the lock breaks {LOCK_FORMAT}: " + "; ".join(found))
    if entry["tool"] != row.tool:
        raise FetchError(f"{row.tool}: the lock names tool {entry['tool']}, and the trust row is {row.tool}'s")
    want = {"kind": row.kind, "identity": row.identity}
    if entry["signer"] != want:
        raise FetchError(f"{row.tool}: the lock's signer is {_sorted(entry['signer'])}, and the trust row pins "
                         f"{_sorted(want)}")
    if unasked(row):
        raise FetchError(f"{row.tool}: {UNASKED[row.kind]}, so Knight fetches nothing for it")
    if not row.identity:
        raise FetchError(f"{row.tool}: the trust row pins no identity (kind {row.kind}); nobody has confirmed "
                         "what its upstream signs, so Knight fetches nothing for it")
    if row.kind == "gosumdb":
        # The pinned Go builder fetches the module and checks it against go.sum, which the lock's h1: line matches. The
        # cooldown holds it all the same.
        if (early := cooldown(entry, row, today)) is not None:
            raise FetchError(early)
        return []
    if row.kind not in KEYED:
        raise FetchError(f"{row.tool}: Knight has no verifier for kind {row.kind}, so it fetches nothing for it")
    if (early := cooldown(entry, row, today)) is not None:
        raise FetchError(early)
    files = entry["artifacts"]
    if len(files) != 1:
        signs = "signed hash list names" if row.kind == SIGNED_LIST else "detached signature signs"
        raise FetchError(f"{row.tool}: an {row.kind} lock names one artifact, the file its {signs}, and "
                         f"this one names {len(files)}")
    mismatch = _file_versions(row.tool, entry)
    if mismatch:
        raise FetchError("; ".join(mismatch))
    for address in [a["url"] for a in files] + [entry["signature"]]:
        _allowed(row, address, "the lock names")
    return list(files)


def _allowed(row: TrustRow, address: str, how: str) -> None:
    """Refuse an address that is not https:// on one of the row's hosts, with no port, user or password."""
    try:
        parts = urllib.parse.urlsplit(address)
        port = parts.port
    except ValueError as exc:
        raise FetchError(f"{row.tool}: {how} {address!r}, which is not an address: {exc}") from exc
    if parts.scheme != "https" or port is not None or parts.username is not None or parts.password is not None:
        raise FetchError(f"{row.tool}: {how} {address}; a fetch reaches https:// addresses only, with no port or user")
    if parts.hostname not in row.hosts:
        raise FetchError(f"{row.tool}: {how} {address}, and {parts.hostname} is not one of the hosts its trust row "
                         f"names ({', '.join(row.hosts) or 'none'})")


def _hold_to(sock: Any, until: float) -> None:
    """Let no read of `sock` wait past `until` by the monotonic clock. A server that drips keeps each read inside a timeout of its own, so
    each one, of the reply's head too, is given only what is left."""
    read = sock.recv_into

    def held(*args: Any, **kwargs: Any) -> int:
        sock.settimeout(min(FETCH_SECONDS, _left(until)))
        try:
            return int(read(*args, **kwargs))
        except TimeoutError:
            # In the words of the look's own end when that is what the read met.
            _left(until)
            raise

    sock.recv_into = held


def _left(until: float) -> float:
    """The seconds left until `until` by the monotonic clock; TimeoutError when there are none."""
    left = until - time.monotonic()
    if left <= 0:
        raise TimeoutError("no whole answer in the time this look may take")
    return left


def _reached(where: tuple[str, int], *_rest: Any, until: float) -> socket.socket:
    """A connection to the first address of the name in `where` that takes one, as socket.create_connection makes it, but with every
    address of the name, and the handshake after it, inside what is left until `until`.

    The look-up of the name takes the time the system's resolver gives it, since a call of the system cannot be ended from here without
    a thread. None begins once the time is up, so at most one look-up ever runs past it."""
    _left(until)
    failed: OSError = OSError(f"no address found for {where[0]}")
    for family, kind, protocol, _name, address in socket.getaddrinfo(*where, type=socket.SOCK_STREAM):
        left = _left(until)
        sock = None
        try:
            sock = socket.socket(family, kind, protocol)
            sock.settimeout(min(FETCH_SECONDS, left))
            sock.connect(address)
            # The handshake is held to the timeout the connection has when it begins.
            sock.settimeout(min(FETCH_SECONDS, _left(until)))
            return sock
        except OSError as exc:
            failed = exc
            if sock is not None:
                sock.close()
    _left(until)
    raise failed


class _Agreed(http.client.HTTPSConnection):
    """An HTTPS connection that tells the handler that made it what its handshake agreed (tlsfacts.facts)."""

    def __init__(self, *args: Any, handler: _TrackedHTTPS, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._handler = handler

    def connect(self) -> None:
        # Imported here: the repository checker loads this module without the package's dependencies.
        from knight import tlsfacts

        until = self._handler.until
        if until is not None:
            # http.client opens its connection through this, and then makes the handshake on what it is given.
            self._create_connection = functools.partial(_reached, until=until)
        super().connect()
        if until is not None:
            _hold_to(self.sock, until)
        # By the lower-cased host, as _allowed compares it: a redirect may spell a row's host in any case.
        agreed = self._handler.links.setdefault(self.host.lower(), [])
        found = tlsfacts.facts(self.sock)
        if found not in agreed:
            agreed.append(found)


class _TrackedHTTPS(urllib.request.HTTPSHandler):
    """urllib's HTTPS handler, keeping for each host it reached each distinct thing its handshakes agreed (`links`). With `until`, a time of
    the monotonic clock, no connection, handshake or read of its own waits past it (`_reached`, `_hold_to`)."""

    until: float | None = None

    def __init__(self, context: Any) -> None:
        super().__init__(context=context)
        self._tls_context = context
        self.links: dict[str, list[dict[str, str]]] = {}

    def https_open(self, req: Any) -> Any:
        return self.do_open(functools.partial(_Agreed, handler=self), req, context=self._tls_context)


def _https_handler(context: Any) -> urllib.request.BaseHandler:
    """urllib's HTTPS handler on `context`, keeping what each host's link agreed; the tests put a fake in its place."""
    return _TrackedHTTPS(context)


def _links(opener: urllib.request.OpenerDirector) -> tuple[dict[str, Any], ...]:
    """Each distinct thing each host the opener reached agreed, `{"host": ..., "tls": ...}` sorted by host, at most
    MAX_LINKS; none from a handler that keeps none (a test's). An entry whose host is no host name or whose record is
    outside tlsfacts' words is dropped, never raised: a record problem never fails a fetch or an install."""
    from knight import tlsfacts

    for handler in getattr(opener, "handlers", ()):
        kept = getattr(handler, "links", None)
        if isinstance(kept, dict):
            links = [{"host": host, "tls": dict(tls)} for host, agreed in sorted(kept.items()) if isinstance(agreed, list)
                     for tls in agreed
                     if isinstance(host, str) and HOST_NAME.fullmatch(host) is not None and tlsfacts.valid(tls)]
            return tuple(links[:MAX_LINKS])
    return ()


class _Redirects(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only to an https:// address on one of the row's hosts."""

    max_redirections = MAX_REDIRECTS

    def __init__(self, row: TrustRow) -> None:
        self.row = row

    def redirect_request(self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any,
                         newurl: str) -> urllib.request.Request | None:
        try:
            _allowed(self.row, newurl, f"{req.full_url} answered {code} with a redirect to")
        except FetchError:
            fp.close()
            raise
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _opener(row: TrustRow, context: Any, until: float | None = None) -> urllib.request.OpenerDirector:
    """An opener with HTTPS as its only scheme and redirects held to the row's hosts; no proxy, file or FTP handler."""
    # `until` is _TrackedHTTPS's: the time by which every read of the opener's connections ends.
    opener, https = urllib.request.OpenerDirector(), _https_handler(context)
    if isinstance(https, _TrackedHTTPS):
        https.until = until
    for handler in (https, _Redirects(row), urllib.request.HTTPDefaultErrorHandler(),
                    urllib.request.HTTPErrorProcessor()):
        opener.add_handler(handler)
    return opener


def _open(opener: urllib.request.OpenerDirector, address: str, what: str, cap: int) -> Any:
    """The response for `address`, refused when its final address left the row's hosts or it announces over `cap`."""
    request = urllib.request.Request(address, headers={"User-Agent": "knight", "Accept-Encoding": "identity"})
    try:
        response = opener.open(request, timeout=FETCH_SECONDS)
    except urllib.error.HTTPError as exc:
        exc.close()
        raise FetchError(f"{what}: {address} answered {exc.code} {exc.reason}") from exc
    except (urllib.error.URLError, OSError, http.client.HTTPException) as exc:
        raise FetchError(f"{what}: {address} could not be fetched: {exc}") from exc
    try:
        length = response.headers.get("Content-Length")
        if length is not None and (not length.strip().isdigit() or int(length) > cap):
            raise FetchError(f"{what}: {address} announces {length.strip()} bytes, over its size cap of {cap}")
    except BaseException:
        response.close()
        raise
    return response


def _chunks(response: Any, address: str, what: str, cap: int) -> Iterator[bytes]:
    """Each chunk of a body, refused as soon as the total runs over `cap`."""
    total = 0
    try:
        while chunk := response.read(CHUNK):
            total += len(chunk)
            if total > cap:
                raise FetchError(f"{what}: {address} sent more than its size cap of {cap} bytes")
            yield chunk
    except (OSError, http.client.HTTPException) as exc:
        raise FetchError(f"{what}: {address} could not be read: {exc}") from exc


def _download_bytes(opener: urllib.request.OpenerDirector, address: str, cap: int, what: str) -> bytes:
    response = _open(opener, address, what, cap)
    with response:
        return b"".join(_chunks(response, address, what, cap))


def _download_file(opener: urllib.request.OpenerDirector, artifact: dict[str, Any], folder: Path, tool: str) -> Path:
    """The artifact's body in a new owner-only temp file in `folder`, held to the lock's size and MAX_ARTIFACT."""
    # Imported here: the repository checker loads this module without the package's dependencies.
    from knight import paths

    what = f"{tool} artifact {artifact['name']}"
    size = artifact["size"]
    cap = MAX_ARTIFACT if size is None else min(size, MAX_ARTIFACT)
    response = _open(opener, artifact["url"], what, cap)
    fd, name = tempfile.mkstemp(dir=folder, prefix=".", suffix=".part")
    temp = Path(name)
    try:
        with response, os.fdopen(fd, "wb") as out:
            total = 0
            for chunk in _chunks(response, artifact["url"], what, cap):
                out.write(chunk)
                total += len(chunk)
            out.flush()
            paths.flush(out.fileno())
        if size is not None and total != size:
            raise FetchError(f"{what}: {artifact['url']} sent {total} bytes, and the lock's size is {size}")
    except BaseException:
        temp.unlink(missing_ok=True)
        raise
    return temp


def _owner_only_folder(folder: Path) -> None:
    """Refuse an artifacts folder that is a link, or not the user's own and closed to other users' writes."""
    info = os.lstat(folder)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
        raise FetchError(f"{folder} is a link, not the user's own, or writable by other users, so another user could "
                         "replace a verified artifact; make the folder owner-only")


def _look(chunks: Iterable[bytes]) -> tuple[str, str]:
    """The SHA-256 of what `chunks` hold together, and words for its size and its first BEGINS bytes. The bytes stand in hexadecimal, so
    nothing a stranger sent reaches a terminal or a record as text, and an error page can be told from a program all the same."""
    digest, size, head = hashlib.sha256(), 0, b""
    for chunk in chunks:
        digest.update(chunk)
        size += len(chunk)
        head += chunk[:BEGINS - len(head)]
    return digest.hexdigest(), f"{size} bytes" + (f" that begin with {head.hex(' ')} in hexadecimal" if head else "")


def verify_sha256(path: Path, sha256: str, what: str) -> None:
    """Refuse the file at `path` unless its SHA-256 is `sha256`, and say of the refused one how long it is and how it begins."""
    with path.open("rb") as handle:
        got, about = _look(iter(lambda: handle.read(CHUNK), b""))
    if got != sha256:
        raise VerifyError(f"{what}: SHA-256 is {got}, and the lock names {sha256}; it is {about}")


def _hosts_alone(words: str, own: str) -> str:
    """`words` with every address in them but `own` cut to its scheme and host.

    A lock's address is a host and a plain path (URL: no user, port, query or fragment), and it stands in the public repository, so it is
    said whole. An address a server sent on to is a stranger's, and any part of it past the host can hold a key that opens the file."""
    def cut(found: re.Match[str]) -> str:
        if found[0] == own:
            return own
        try:
            parts = urllib.parse.urlsplit(found[0])
            return f"{parts.scheme}://{parts.hostname}/..." if parts.hostname else "an address with no host"
        except ValueError:
            return "an address that cannot be read"

    return re.sub(r"[A-Za-z][A-Za-z0-9+.-]*://\S+?(?=[;,:]?(?:\s|$))", cut, words)


def _asked_again(reason: str, entry: dict[str, Any], row: TrustRow) -> str:
    """What to add to the `reason` of a build of the tool that Docker ended over the SHA-256 of a file it fetched (ADD --checksum); "" for any other reason.

    Docker throws the refused file away and names its two hashes alone. So Knight asks the file's address once more, over the trust row's
    hosts as any fetch of its own, and says what came: the refused bytes again, the pinned file, or others. It is looked at as data and
    kept nowhere, and no build is tried again with it. An address that sends on to a host the row does not name, as GitHub's releases do,
    is not followed there, and the words say so, with the host alone of any address but the lock's own (`_hosts_alone`).

    Nothing here raises: the build has failed, and this only says more of it. `entry` is a lock read_lock has checked, so its artifacts
    have the names and addresses read here. Over all its redirects the look ends LOOK_SECONDS after it began, however slowly a server
    drips or however many addresses a name has, but for one look-up of a name (`_reached`, `_hold_to`)."""
    refused = SUM_REFUSED.search(reason)
    if refused is None:
        return ""
    got, pinned = refused["got"], refused["pinned"]
    artifact = next((a for a in entry["artifacts"] if a.get("sha256") == pinned and isinstance(a.get("url"), str)), None)
    if artifact is None:
        return ""
    address, what = artifact["url"], f"{row.tool} artifact {artifact['name']}"
    # Imported here: the repository checker loads this module without the package's dependencies.
    from knight import trust

    try:
        _allowed(row, address, f"{what} comes from")
        # Never more than a fetch may keep, whatever size the lock names, and never less: a refused file is often longer than the pinned
        # one, as an error page in the place of a small signature is, and what it is can only be said once it was read.
        with _open(_opener(row, trust.chosen_context(), time.monotonic() + LOOK_SECONDS), address, what, MAX_ARTIFACT) as response:
            now, about = _look(_chunks(response, address, what, MAX_ARTIFACT))
    except (FetchError, trust.TrustError, OSError, ValueError) as exc:
        if isinstance(exc.__cause__, urllib.error.HTTPError):
            # The words beside a status are the server's own, and those of a refused redirect hold its address in any form.
            return f". Asked once more, to see what it sends: {address} answered {exc.__cause__.code}"
        return ". Asked once more, to see what it sends: " + _hosts_alone(str(exc), address)
    except Exception as exc:  # noqa: BLE001 - the build has failed already, and an error nobody foresaw is not a slow server
        return f". Asked once more, but the look itself failed with {type(exc).__name__}, so what {address} sends is unknown"
    if now == pinned:
        return f". Asked once more, {address} sent the pinned file, {about}: the first answer was another, so run knight tools install again"
    return f". Asked once more, {address} sent {'the refused bytes again' if now == got else f'others, with SHA-256 {now}'}: {about}"


def verify_openpgp(signature: bytes, path: Path, row: TrustRow) -> None:
    """Refuse the file at `path` unless `signature` is a good detached signature over it from the row's pinned key.

    The system gpgv, the first of GPGV_PATHS that is there (`gpgv_path`; PATH is never searched), checks it against a
    keyring holding the pinned key alone, in an empty home folder of its own, so no key the user's own GnuPG trusts
    takes part. It passes only on a zero exit with a good signature whose primary key fingerprint is the row's
    identity, and with no status that marks a bad, expired or revoked signature or key, or signed data inside the
    signature file (REFUSING_STATUS).
    """
    gpgv = gpgv_path()
    if gpgv is None:
        raise VerifyError(f"{row.tool}: gpgv is not installed at any of {', '.join(GPGV_PATHS)}, so the signature "
                         "cannot be checked; install GnuPG's gpgv and run knight doctor")
    keyring = _keyring(row.key)
    with tempfile.TemporaryDirectory(prefix="knight-gpgv-") as work:
        folder = Path(work)
        home = folder / "home"
        home.mkdir(mode=0o700)
        (folder / "pinned.gpg").write_bytes(keyring)
        (folder / "artifact.sig").write_bytes(signature)
        argv = [gpgv, "--homedir", str(home), "--status-fd", "1", "--keyring", str(folder / "pinned.gpg"),
                str(folder / "artifact.sig"), str(path)]
        run = _gpgv(argv, row.tool)
    problem = _signature_problem(run.stdout.decode("utf-8", "replace"), run.returncode, row.identity)
    if problem is not None:
        raise VerifyError(f"{row.tool}: the signature on {path.name} does not verify against the pinned key "
                         f"{row.identity}: {problem}")


def _gpgv(argv: list[str], tool: str) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(argv, capture_output=True, timeout=FETCH_SECONDS, check=False,
                              env={"LC_ALL": "C", "PATH": os.defpath})
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise VerifyError(f"{tool}: gpgv did not run to its end: {exc}") from exc


# How an OpenPGP cleartext signed message starts. Only this form is read, since a binary message can be compressed and
# grow far past the cap its own bytes were held to.
CLEARTEXT_BEGIN = b"-----BEGIN PGP SIGNED MESSAGE-----"


def verify_openpgp_list(signed: bytes, artifact: dict[str, Any], row: TrustRow) -> None:
    """Refuse `artifact` unless `signed` is a hash list the row's pinned key signed that names the lock's SHA-256 for it.

    `signed` is one OpenPGP cleartext signed message, checked by gpgv as verify_openpgp checks a detached signature: the
    pinned key alone in the keyring, an empty home, a zero exit, a good signature whose primary key is the row's
    identity and no refusing status, but for the one `PLAINTEXT` status such a message always has. The list is read only
    from what gpgv writes out as the signed text, never from `signed`, so words before, after or between the armor are
    never read as signed. It must hold exactly one line for the artifact's name, `SHA256(<name>)=<hash>`, and that hash
    must be the lock's; the fetched bytes are then held to the lock's hash (verify_sha256).
    """
    name = artifact["name"]
    gpgv = gpgv_path()
    if gpgv is None:
        raise VerifyError(f"{row.tool}: gpgv is not installed at any of {', '.join(GPGV_PATHS)}, so the signed hash list "
                         "cannot be checked; install GnuPG's gpgv and run knight doctor")
    if not signed.startswith(CLEARTEXT_BEGIN):
        raise VerifyError(f"{row.tool}: the signed hash list is not an OpenPGP cleartext signed message")
    keyring = _keyring(row.key)
    with tempfile.TemporaryDirectory(prefix="knight-gpgv-") as work:
        folder = Path(work)
        home, text = folder / "home", folder / "list.txt"
        home.mkdir(mode=0o700)
        (folder / "pinned.gpg").write_bytes(keyring)
        (folder / "list.asc").write_bytes(signed)
        run = _gpgv([gpgv, "--homedir", str(home), "--status-fd", "1", "--keyring", str(folder / "pinned.gpg"),
                     "--output", str(text), str(folder / "list.asc")], row.tool)
        problem = _signature_problem(run.stdout.decode("utf-8", "replace"), run.returncode, row.identity, cleartext=True)
        if problem is None:
            try:
                lines = text.read_bytes().decode("utf-8", "replace").splitlines()
            except OSError as exc:
                raise VerifyError(f"{row.tool}: gpgv wrote no signed text: {exc}") from exc
    if problem is not None:
        raise VerifyError(f"{row.tool}: the signed hash list does not verify against the pinned key {row.identity}: {problem}")
    named = [line for line in lines if line.startswith(f"SHA256({name})=")]
    if len(named) != 1:
        raise VerifyError(f"{row.tool}: the signed hash list names the SHA-256 of {name} {len(named)} times, and it must once")
    if named[0] != f"SHA256({name})={artifact['sha256']}":
        raise VerifyError(f"{row.tool}: the signed hash list names another SHA-256 for {name} than the lock does")


def _signature_problem(status: str, code: int, identity: str, *, cleartext: bool = False) -> str | None:
    """Why gpgv's status lines and exit code do not show a good signature from primary key `identity`, or None.

    `cleartext` is for a cleartext signed message, whose text gpgv reports with one `PLAINTEXT` status; anything but one is
    refused, and for a detached signature any is (REFUSING_STATUS)."""
    lines = [line.split() for line in status.splitlines() if line.startswith("[GNUPG:] ")]
    words = [line[1:] for line in lines if len(line) > 1]
    if cleartext:
        texts = sum(1 for w in words if w[0] == "PLAINTEXT")
        if texts != 1:
            return f"gpgv read {texts} signed texts, and a hash list is one"
        words = [w for w in words if w[0] != "PLAINTEXT"]
    refusing = sorted({w[0] for w in words if w[0] in REFUSING_STATUS})
    if refusing:
        return "gpgv reported " + ", ".join(refusing)
    if code != 0:
        return f"gpgv exited {code}"
    signatures = sum(1 for w in words if w[0] == "NEWSIG")
    good = sum(1 for w in words if w[0] == "GOODSIG")
    valid = [w for w in words if w[0] == "VALIDSIG"]
    if not valid or good != len(valid) or signatures not in (0, len(valid)):
        return "gpgv did not report a good signature for every signature it read"
    for w in valid:
        primary = w[10] if len(w) == 11 else ""
        if primary != identity:
            return f"it was made by key {primary or 'unknown'}, and the trust row pins {identity}"
    return None


def _keyring(key: bytes) -> bytes:
    """The pinned key as the binary OpenPGP packets gpgv reads as a keyring; an armored key is decoded first."""
    if not key.lstrip().startswith(ARMOR_BEGIN):
        return key
    text = key.replace(b"\r\n", b"\n")
    try:
        body = text.split(ARMOR_BEGIN, 1)[1].split(ARMOR_END, 1)[0]
        # Armor headers end at the first empty line; the line that starts with "=" is the optional checksum.
        lines = body.split(b"\n\n", 1)[1].split(b"\n")
        data = b"".join(line.strip() for line in lines if line.strip() and not line.startswith(b"="))
        return base64.b64decode(data, validate=True)
    except (IndexError, binascii.Error) as exc:
        raise VerifyError(f"the pinned key is not armored OpenPGP text: {exc}") from exc


# --- consent and the tools chain -----------------------------------------------------------------------------------
#
# `knight tools install` installs nothing until the person at the command line consents to a screen (`screen`): one
# block per tool Knight builds from a folder with a tool lock, in catalog order, naming its version and tier, its
# official source, its license, what its upstream signs and the identity Knight pins for it, its build folder and every
# artifact the lock names. The screen ends with the lock hash, the SHA-256 of the canonical map of every lock entry it
# shows, and its own SHA-256. At a terminal the answer is a typed yes; without one, only `--accept-lock` naming the lock
# hash shown consents. The flag consents only in CI mode, as knight ci detects its job
# (ci.mode_refusal: a GitHub Actions job named by GITHUB_EVENT_NAME, for an event knight ci runs under and from no
# fork, under an installed anchor with admin mode off and the root-owned CI runner marker beside it, ci.marker_path),
# only with the current lock hash exactly, which the marker must hold too (ci.marker_lock), and only from an operator
# command: never in a process that made a run credential (credential.issued_here), which is the run loop's. Such a
# consent is recorded with "how": "ci_marker" and the marker's path and lock hash.
# `consent` records the answer, `tool_consent` or `tool_declined`, and an install proceeds only on the newest answer
# being a consent for the lock hash the checkout holds then (`consented`).
#
# The answers go into the tools chain, `tools_chain`, beside the machine lock in the pinned Knight home. It is written
# with the audit chain's own entry format, hash rules, lock and flushed write (audit.py `_entry`, `verified_entries`,
# `wait_lock`, `_write_entry`), so audit.verify checks it as it checks an engagement chain. Its entries carry
# TOOLS_CHAIN_ID where an engagement chain's carry the engagement, an id paths.safe_id refuses, so no engagement can
# take it, and the chain sits outside the audit folder, so no engagement id names its file.
#
# The command refuses while any engagement under the home has open work or a run credential not yet expired (`in_use`),
# and tries nothing again later: it starts no thread, timer or process that outlives it.

TOOLS_CHAIN = "chain.jsonl"
# A colon names no file, so paths.safe_id, and with it every engagement path, refuses this id.
TOOLS_CHAIN_ID = "knight:tools"
CONSENT, DECLINED = "tool_consent", "tool_declined"
INSTALLED, INSTALL_FAILED = "tool_installed", "tool_install_failed"
ANSWERS = (CONSENT, DECLINED)
QUESTION = "Install these tools from their official sources and build their images on this machine?"
# Tools whose catalog notes line is about their license, so the screen shows it.
LICENSE_NOTED = frozenset({"nmap"})
# A third-party tool's second image, by its build folder, with the folder that holds the tool's lock. It
# holds no lock of its own and installs the same packages, so it builds and runs only while the operator's newest answer is a
# yes that covers that lock, and the tool itself is installed (`second_image_refusal`), and only while both folders are the
# ones a person reviewed together (`second_image_difference`). containers/zap-active/, the catalog's other extra
# build, is older and is not held to this (docs/engineering/known-gaps.md).
SECOND_IMAGES = {"browser-signin": "browser"}
SECOND_FORMAT = "knight-second-images/1"
SECOND_TABLE = "second-images.yaml"
SECOND_SHOWN = "config/supply/" + SECOND_TABLE
# The files of a tool's own folder that name its base image and its packages.
PIN_FILES = ("Dockerfile", "requirements.txt", LOCK)
# What the hash in the lock pins, for a row whose upstream signs nothing Knight checks.
PINNED_BY_HASH = {"registry_digest": "the image digest, and the SHA-256 of any file the lock names beside it", "pypi_hash": "each wheel's SHA-256",
                  "npm_lock": "each package's SHA-512 and each other file's SHA-256", "none": "each file's SHA-256",
                  "sigstore": "each file's SHA-256"}


class ConsentError(Exception):
    """Nothing was installed: there is no consent for the lock the checkout holds, or a tool may be in use."""


@dataclass(frozen=True)
class Screen:
    """The consent screen as shown, the lock hash it names, its own SHA-256, each tool's version and lock entry, and why the
    install refuses each tool it refuses."""

    text: str
    lock_sha256: str
    screen_sha256: str
    tools: tuple[dict[str, str], ...]
    # Why the install refuses a tool of `tools`, by tool (`refusal`).
    refused: dict[str, str]


def tools_chain() -> Path:
    """`<Knight home>/tools/chain.jsonl`, beside the machine lock under the home `paths.home` pins."""
    return machine_lock_path().parent / TOOLS_CHAIN


def screen(root: Path | None = None, also: Sequence[str] = ()) -> Screen:
    """The consent screen for every tool Knight builds from a folder with a tool lock in the checkout (`root`). A tool no call can
    use yet, or ever on this machine, is left out, and its lines say how to ask for it, unless `also` names it (`left_out`).

    Raises ConsentError when `also` names a tool this install would not leave out, or when the trust table, the catalog or a lock cannot be read, or a lock breaks its trust row or
    its folder's pins (`lock_problems`): Knight asks nothing about a lock it would refuse.
    """
    # Imported here: the repository checker loads this module without the package's dependencies.
    from knight.output import terminal

    repo = _repo(root)
    try:
        found = lock_problems(repo)
    except packed.PackedError as exc:
        raise ConsentError(f"the tool locks cannot be read, so Knight asks nothing: {exc}") from exc
    if found:
        raise ConsentError("the tool locks in this checkout break their rules, so Knight asks nothing: " + "; ".join(found))
    try:
        folder_of = {tool: name for name, tool in locked_folders(repo).items()}
        rows = {row.tool: row for row in trust_rows(repo)}
        catalog = _catalog_tools(repo)
        # Knight's own builds come after the catalog's tools (D8 A), in IN_HOUSE's order.
        order = [tool for tool in catalog if tool in folder_of] + [tool for tool in IN_HOUSE if tool in folder_of]
        entries = {tool: read_lock(folder_of[tool], repo) for tool in order}
    except (TrustRootError, LockError, AttributeError) as exc:
        raise ConsentError(f"the consent screen cannot be read from this checkout: {exc}") from exc
    lines = ["Knight builds each third-party tool below on this machine, from its build folder in this checkout and",
             "the artifacts its official source publishes. On your yes it fetches each artifact from that source,",
             "checks it against the trust root this checkout pins, and builds the image here. Knight never ships",
             "the tools themselves.", ""]
    if stray := [tool for tool in also if tool not in entries or not left_out(rows[tool], catalog)]:
        raise ConsentError(f"--also is for a tool this install leaves out, and {', '.join(tool or 'an empty name' for tool in stray)} is none of them: "
                           f"{', '.join(tool for tool in order if left_out(rows[tool], catalog)) or 'there is none now'}")
    refused = {tool: why for tool in order if (why := refusal(rows[tool], catalog, also)) is not None}
    for tool in order:
        lines.extend(_block(tool, entries[tool], rows[tool], IN_HOUSE[tool] if tool in IN_HOUSE else catalog[tool], refused.get(tool)))
        lines.append("")
    # A tool with a trust row whose catalog entry names no build folder (no `wrapper:`); its folder may already exist.
    unbuilt = [row.tool for row in rows.values() if row.tool not in folder_of]
    if unbuilt:
        lines.extend([f"Also not installed by this command: {', '.join(unbuilt)}, which the catalog names no build "
                      "folder for yet.", ""])
    lock_hash = hashlib.sha256(canonical_lock_bytes(entries)).hexdigest()
    lines.append(f"Lock hash: {lock_hash}")
    body = "".join(terminal(line) + "\n" for line in lines)
    digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
    tools = tuple({"tool": tool, "version": entries[tool]["version"], "lock_entry_sha256": lock_sha256(entries[tool])}
                  for tool in order)
    return Screen(text=body + f"Screen SHA-256: {digest}\n", lock_sha256=lock_hash, screen_sha256=digest, tools=tools, refused=refused)


def _block(tool: str, entry: dict[str, Any], row: TrustRow, listed: dict[str, Any], refused: str | None) -> list[str]:
    """The screen's lines for one tool. `refused` is why the install refuses it, or None; that sentence is then all the screen says of it, since nothing of it is fetched. `listed` is its catalog entry, or for one of Knight's own builds its IN_HOUSE
    entry, whose first line says what it is and names its one package, since the lock's version is that package's."""
    if refused is not None:
        return [f"{tool} {entry['version']}", f"  Not installed yet: {refused}"]
    source = str(listed.get("upstream", ""))
    license_line = f"  License: {listed.get('license', 'not named in the catalog')}"
    if tool in LICENSE_NOTED:
        host = urllib.parse.urlsplit(source).hostname or source
        license_line += (f". You install {tool} from {host} yourself: Knight fetches it from there on your yes and does "
                         "not redistribute it")
    own = tool in IN_HOUSE
    first = (f"{tool}, {listed['what']}, with its one package, {listed['package']} {entry['version']}; repository tier: "
             "the version Knight's CI tested" if own else f"{tool} {entry['version']}, repository tier: the version "
             "Knight's CI tested")
    lines = [first, f"  Official source: {source}", license_line]
    # The owner approved the license text on the screen (2026-11-04): the license line and the terms link. The catalog's
    # notes stay off the screen; they carry the counsel to-do that GA-303 tracks.
    if tool in LICENSE_NOTED and listed.get("license_terms"):
        lines.append(f"  License terms: {listed['license_terms']}")
    lines.append(f"  Upstream signs: {_signs(row)}")
    if exempt(row):
        named = f"{tool}, {listed['what']}," if own else tool
        lines.append(f"  Exempt by name: no signer identity, pinned hash only. {named} {_exempt_words(tool)}; the install "
                     "checks this lock against the pins its build folder builds from")
    if own:
        # Once the relay's image is on the export list (images.net_images), exporting
        # knight-net's images needs it installed.
        lines.append(f"  Exported to knight-net: knight net images export needs {tool} installed, as it needs every web "
                     "tool")
    lines.append(f"  Build folder: {layout.place(entry['folder'])}/ (Knight builds the image on this machine and never ships the "
                 "tool)")
    for second in sorted(name for name, first in SECOND_IMAGES.items() if first == entry["folder"]):
        lines.append(f"  Second image: {layout.place(second)}/, built by knight tools build and knight net images export from the same "
                     f"base and the same pinned packages, only while a yes to {tool} is the newest answer here")
    for artifact in entry["artifacts"]:
        lines.append(f"  Artifact {artifact['name']}: {_artifact_line(artifact)}")
    lines.append(f"  Lock entry SHA-256: {lock_sha256(entry)}")
    return lines


def _signs(row: TrustRow) -> str:
    if row.kind == SIGNED_LIST:
        return ("one list of each release's file hashes with OpenPGP; Knight checks the list with gpgv against the key it "
                f"pins, fingerprint {row.identity}, and the file against the hash the list names")
    if row.kind == "openpgp":
        return ("each release with OpenPGP; Knight checks the signature with gpgv against the key it pins, fingerprint "
                f"{row.identity}")
    if row.kind == "gosumdb":
        return ("nothing on the release itself; the pinned Go builder checks the module against go.sum, which the "
                f"lock's module line matches. Knight pins the Go checksum database's key {row.identity} for a later "
                "release and does not use it yet")
    if row.kind == "sigstore":
        return (f"each release with Sigstore, as {row.identity}; Knight has no Sigstore verifier yet, so it checks "
                f"nothing it signs and checks the hash in the lock ({PINNED_BY_HASH[row.kind]})")
    return f"nothing Knight checks; Knight checks the hash in the lock ({PINNED_BY_HASH[row.kind]})"


def _exempt_words(tool: str) -> str:
    """Why `tool` installs with no signer identity, for the consent screen."""
    if tool in EXEMPT_WORDS:
        return EXEMPT_WORDS[tool]
    anew = f"; {ORDERED_ANEW[tool]}" if tool in ORDERED_ANEW else ""
    return f"installs by its fingerprint alone, {ORDER}{anew}: Knight checks no signature on it"


def exempt(row: TrustRow) -> bool:
    """Whether the install takes `row`'s tool with no signer identity: its row pins none, and NO_IDENTITY_EXEMPT or
    ORDERED names it."""
    return not row.identity and (row.tool in NO_IDENTITY_EXEMPT or row.tool in ORDERED)


def fingerprint(path: packed.Tree, entry: dict[str, Any]) -> str:
    """What a line of ORDERED holds for the tool built from the folder `path` with the lock `entry`: the hash of each artifact the
    lock names, sorted, with a comma between, and, where the folder holds a requirements file, `packages:` and one SHA-256 over every
    package line of each (requirements.txt, build-requirements.txt): name, version or address, marker and hashes. A folder with a
    package-lock.json adds `npm:` and one SHA-256 over all that file says, since a mark such as `optional` decides what npm installs as
    much as an address does; one that is no JSON reads `npm:unread`, which no line holds, and `_npm_tree` says why. A comment, the
    spacing or the order of the lines moves nothing."""
    parts = sorted({next((a[key] for key in ("sha256", "integrity", "h1") if key in a), None) or a["ref"].rpartition("@")[2] for a in entry["artifacts"]})
    packages = sorted(f"{parts[0]} {line}" for parts in _under(path) if len(parts) == 1 and parts[0].endswith("requirements.txt")
                      for line in _logical_lines((path / parts[0]).read_text(encoding="utf-8")) if line and not line.startswith("#"))
    if packages:
        parts.append("packages:" + hashlib.sha256("\n".join(packages).encode("utf-8")).hexdigest())
    if (path / "package-lock.json").is_file():
        try:
            said = json.dumps(json.loads((path / "package-lock.json").read_text(encoding="utf-8")), sort_keys=True)
            parts.append("npm:" + hashlib.sha256(said.encode("utf-8")).hexdigest())
        except (ValueError, RecursionError):
            parts.append("npm:unread")
    return ", ".join(parts)


def ordered_problems(root: Path | None = None) -> list[str]:
    """What is wrong with ORDERED beside its fingerprints, which `lock_problems` holds: a tool with no trust row, one whose row pins
    a signer, and one NO_IDENTITY_EXEMPT names already. For scripts/check_repo.py. Raises TrustRootError when the table cannot be read."""
    rows, found = {row.tool: row for row in trust_rows(_repo(root))}, []
    for tool in sorted(ORDERED):
        if tool not in rows:
            found.append(f"supply.ORDERED: {tool} has no trust row, so its line opens nothing and goes out")
        elif rows[tool].identity:
            found.append(f"supply.ORDERED: {tool}'s trust row pins a signer, so it needs no line here")
        if tool in NO_IDENTITY_EXEMPT:
            found.append(f"supply.ORDERED: NO_IDENTITY_EXEMPT names {tool} already, so one of the two goes out")
    return found


def unasked(row: TrustRow) -> bool:
    """Whether `row`'s tool waits for the maintainer's yes: it is built here from Go source or taken by a signed list of
    hashes, and the list of its kind, GO_SOURCE_AGREED or SIGNED_LIST_AGREED, does not name it."""
    agreed = {"gosumdb": GO_SOURCE_AGREED, SIGNED_LIST: SIGNED_LIST_AGREED}
    return row.kind in agreed and row.tool not in agreed[row.kind]


def unfetchable(row: TrustRow) -> str | None:
    """Why the install refuses a tool whatever its lock says, as the verified fetch refuses it, or None. A tool exempt
    by name (`exempt`) is checked against its folder's pins instead, and is not refused here. One that waits for the
    maintainer (`unasked`) is refused first, whatever its row pins."""
    if unasked(row):
        return f"{UNASKED[row.kind]}, so this install refuses {row.tool} and fetches nothing for it"
    if exempt(row):
        return None
    if not row.identity:
        return (f"Knight pins no identity for {row.tool}'s upstream, so this install refuses {row.tool} and fetches "
                "nothing for it")
    if row.kind not in (*KEYED, "gosumdb"):
        return (f"Knight has no verifier for kind {row.kind}, so this install refuses {row.tool} and fetches nothing "
                "for it")
    return None


def on_a_mac() -> bool:
    """Whether this machine can hold knight-re, the sealed virtual machine every call of the re lane runs in."""
    return sys.platform == "darwin"


def not_for_here(listed: Any) -> bool:
    """Whether no call can ever use the tool on this machine: its catalog entry `listed` names no lane but re, whose calls run in
    knight-re, on a Mac alone, and this is none. What it is on a Mac does not change."""
    return isinstance(listed, dict) and listed.get("lanes") == ["re"] and not on_a_mac()


def left_out(row: TrustRow, catalog: Any) -> bool:
    """Whether the install takes `row`'s tool only when a person asks for it by name (knight tools install --also): one the catalog
    calls proposed, so no call can use it yet, with a whole line in PROPOSED_AGREED, or a current one no call can use on this machine
    (`not_for_here`); and a way to check it. A build that fails is never left out: the install says so and ends with 1."""
    listed = catalog.get(row.tool) if isinstance(catalog, dict) else None
    if row.tool in IN_HOUSE or not isinstance(listed, dict) or unfetchable(row) is not None:
        return False
    if listed.get("status") in RUNNABLE:
        return not_for_here(listed)
    return listed.get("status") == "proposed" and agreed_problem(row.tool) is None


def refusal(row: TrustRow, catalog: Any, also: Sequence[str] = ()) -> str | None:
    """Why the install refuses `row`'s tool, or None: `unfetchable`'s reason, or a status in `catalog` the gate does not let
    run. A tool the install leaves out passes only with its name in `also` (`left_out`). Knight's own builds (IN_HOUSE) have no status."""
    why = unfetchable(row)
    if why is not None or row.tool in IN_HOUSE:
        return why
    listed = catalog.get(row.tool) if isinstance(catalog, dict) else None
    status = listed.get("status") if isinstance(listed, dict) else None
    if left_out(row, catalog):
        why = (f"a call to {row.tool} runs on a Mac alone, in knight-re, and this machine is none" if status in RUNNABLE
               else f"no call can use {row.tool} yet")
        return None if row.tool in also else (f"{why}, so this install leaves it out and fetches nothing for it; "
                                              f"to install it all the same, run knight tools install --also {row.tool}")
    if status in RUNNABLE:
        return None
    return (f"{row.tool} is {status or 'not listed'} in the catalog and Knight's maintainer has not agreed yet to install it, so this install "
            f"refuses {row.tool} and fetches nothing for it")


def agreed_problem(tool: str, today: datetime.date | None = None) -> str | None:
    """What is wrong with `tool`'s line in PROPOSED_AGREED, or None when it holds a real day that is not ahead of `today` (by
    default the date in Coordinated Universal Time), words, and where they stand. Whether the words are a yes, a person reads."""
    line = PROPOSED_AGREED.get(tool)
    if not (isinstance(line, tuple) and len(line) == 3 and all(isinstance(part, str) for part in line)):
        return f"{tool} has no line of a day, the maintainer's words and where they stand"
    day, words, where = line
    try:
        dated = datetime.date.fromisoformat(day)
    except ValueError:
        dated = None
    if dated is None or dated.isoformat() != day:
        return f"{tool} names no day, written YYYY-MM-DD, of the maintainer's yes"
    if dated > (today or datetime.datetime.now(datetime.UTC).date()):
        return f"{tool} names a day to come, {day}"
    if len(re.findall(r"[A-Za-z]+", words)) < 3 or len(re.findall(r"[A-Za-z]+", where)) < 1:
        return f"{tool} carries no words of the maintainer's, or not where they stand"
    return None


def agreed_problems(root: Path | None = None) -> list[str]:
    """What is wrong with PROPOSED_AGREED, for scripts/check_repo.py: each line's own problem (`agreed_problem`), and a line for
    a tool the catalog does not call proposed, which has to go. Raises LockError when the catalog cannot be read."""
    catalog, found = _catalog_tools(_repo(root)), []
    for tool in sorted(PROPOSED_AGREED):
        if (problem := agreed_problem(tool)) is not None:
            found.append(f"supply.PROPOSED_AGREED: {problem}")
        listed = catalog.get(tool) if isinstance(catalog, dict) else None
        if not isinstance(listed, dict) or listed.get("status") != "proposed":
            found.append(f"supply.PROPOSED_AGREED: the catalog does not call {tool} proposed, so its line goes out")
    return found


def status_refusal(row: TrustRow, root: Path | None = None) -> str | None:
    """`refusal`'s reason when the catalog's status stands in the way: the daily freshness scan asks it before it builds. A
    proposed tool with no whole line in PROPOSED_AGREED is one nobody may use yet, so it is named here even when its trust row
    refuses it too, and the scan calls it no error; a retired tool is named when its row would take it. Every other status,
    current and a misspelt one and none at all, gives None: that tool is built and scanned, or the scan's own check names it,
    loudly. Raises LockError when the catalog cannot be read."""
    catalog = _catalog_tools(_repo(root))
    listed = catalog.get(row.tool) if isinstance(catalog, dict) else None
    status = listed.get("status") if isinstance(listed, dict) else None
    waits = status == "proposed" and agreed_problem(row.tool) is not None
    gone = status == "retired" and unfetchable(row) is None
    return refusal(row, catalog) if waits or gone else None


def _artifact_line(artifact: dict[str, Any]) -> str:
    if "integrity" in artifact:
        return (f"{artifact['url']}, {artifact['integrity']}, installed by npm in the build, which checks it and every package "
                "under it against package-lock.json")
    if "url" in artifact:
        size = artifact["size"]
        return (f"{artifact['url']}, SHA-256 {artifact['sha256']}, "
                + (f"{size} bytes" if size is not None else "size not recorded in the lock"))
    if "h1" in artifact:
        return (f"{artifact['path']} {artifact['version']}, {artifact['h1']}, fetched by the pinned Go builder and "
                "checked against go.sum")
    return f"{artifact['ref']}, pulled by its digest when the image is built"


def consent(*, at_terminal: bool, confirm: Callable[[str], bool], accept_lock: str | None, show: Callable[[str], None],
            root: Path | None = None, also: Sequence[str] = ()) -> dict[str, Any]:
    """Show the consent screen through `show`, take the answer, and record it in the tools chain; returns its entry. The tools
    `also` names (`screen`) stand in the entry under "also", so the yes covers them and an install without it does not.

    It refuses first, asking nothing, while a tool may be in use (`in_use`). Then `accept_lock`, when given, is refused
    in a process that made a run credential and outside CI mode, must be the lock hash shown, which the CI runner
    marker must hold too, and records a consent with "how": "ci_marker" and the marker's path and lock hash; otherwise at a terminal `confirm` asks the person, and a yes records `tool_consent` and
    anything else `tool_declined`, each with "how": "terminal". Without a terminal and without `accept_lock` it refuses. Every refusal raises ConsentError and records nothing.
    """
    busy = in_use()
    if busy:
        raise ConsentError("a tool may be in use, so knight tools install installs nothing and tries nothing again by "
                           "itself: " + "; ".join(busy) + "; try again once that work has finished or its run "
                           "credential has expired")
    shown = screen(root, also)
    show(shown.text)
    extra: dict[str, Any] = {"also": sorted(set(also))} if also else {}
    if accept_lock is not None:
        from knight import ci, credential

        made = credential.issued_here()
        if made:
            raise ConsentError("--accept-lock consents only from an operator command, and this process made the run "
                               f"credential for {'; '.join(made)}, so it runs the run loop; nothing was recorded or "
                               "installed")
        outside = ci.mode_refusal(os.environ)
        if outside:
            raise ConsentError(f"--accept-lock consents only in CI mode, and this is not CI mode: {outside}; at a "
                               "terminal, type yes instead; nothing was recorded or installed")
        if not SHA256.fullmatch(accept_lock):
            raise ConsentError("--accept-lock must be the lock hash the screen shows, 64 lower-case hexadecimal digits; "
                               "nothing was recorded or installed")
        if accept_lock != shown.lock_sha256:
            raise ConsentError(f"--accept-lock names {accept_lock}, and the lock hash shown is {shown.lock_sha256}; a "
                               "consent covers one lock hash, so nothing was recorded or installed")
        marker = ci.marker_path()
        try:
            held = ci.marker_lock(marker)
        except OSError as exc:
            raise ConsentError(f"the CI runner marker {marker} cannot be read ({exc.strerror or exc}); nothing was "
                               "recorded or installed") from None
        if held != shown.lock_sha256:
            raise ConsentError(f"the CI runner marker {marker} names lock hash {held}, and the lock hash shown is "
                               f"{shown.lock_sha256}: root writes the marker for one lock hash, so a lock that moved "
                               "needs root to write it again; nothing was recorded or installed")
        how, yes = "ci_marker", True
        extra["marker"] = {"path": str(marker), "lock_sha256": held}
    elif at_terminal:
        how, yes = "terminal", confirm(QUESTION)
    else:
        raise ConsentError("no terminal to type yes at, so nothing was recorded or installed; to consent without one, "
                           "read the screen above and run knight tools install --accept-lock with the lock hash it "
                           "shows")
    data = {"lock_sha256": shown.lock_sha256, "screen_sha256": shown.screen_sha256,
            "tools": [dict(tool) for tool in shown.tools], "how": how, "pid": os.getpid()} | extra
    return _tools_append(CONSENT if yes else DECLINED, data)


def consented(entry: dict[str, Any], root: Path | None = None) -> dict[str, Any]:
    """`entry`, once it is the tools chain's newest answer, a consent, and for the lock hash and the screen the checkout holds now.

    An install calls it before anything else. Raises ConsentError otherwise, so a lock, or anything else the screen says
    of a tool, such as whether the install refuses it, that moved between the screen and the install, an older consent, a decline or an entry the chain does not hold installs nothing.
    """
    chain = tools_entries()
    if entry not in chain:
        raise ConsentError("the consent given is not an entry of the tools chain, so nothing is installed")
    answers = [e for e in chain if e.get("kind") in ANSWERS]
    if answers[-1] != entry:
        raise ConsentError(f"entry {entry.get('seq')} is not the newest answer in the tools chain, so it consents to "
                           "nothing; run knight tools install again")
    if entry.get("kind") != CONSENT:
        raise ConsentError(f"the newest answer in the tools chain is {entry.get('kind')}, so nothing is installed")
    shown = screen(root, entry["data"].get("also", ()))
    now, given = shown.lock_sha256, entry["data"].get("lock_sha256")
    if given != now:
        raise ConsentError(f"the consent covers lock hash {given}, and the locks in this checkout now hash to {now}: a "
                           "lock moved after the screen was shown, so nothing is installed; run knight tools install "
                           "again to read the new screen")
    if entry["data"].get("screen_sha256") != shown.screen_sha256:
        raise ConsentError("what the screen says of these tools moved after the yes, so nothing is installed; run knight tools "
                           "install again to read the new screen")
    return entry


def tools_entries() -> list[dict[str, Any]]:
    """The tools chain's entries, verified with the audit chain's rules; empty when there is no chain.

    Raises audit.AuditError at the first break, and when the chain is a symbolic link or it or its folder is not the
    user's own and closed to other users.
    """
    from knight import audit

    fd = _open_tools_chain(os.O_RDONLY)
    if fd is None:
        return []
    with os.fdopen(fd, "r", encoding="utf-8") as fh:
        audit.wait_lock(fh.fileno(), fcntl.LOCK_SH, audit.LOCK_SECONDS, "the tools chain")
        text = fh.read()
    audit._whole(text)
    return audit.verified_entries(text)


def _tools_append(kind: str, data: dict[str, Any]) -> dict[str, Any]:
    """Append one entry to the tools chain, as audit.append does with a check: under the chain's exclusive lock, only
    onto a chain that verifies whole, written whole and flushed, and cut back on a failed write."""
    from knight import audit, paths

    path = tools_chain()
    paths.private_dir(path.parent)
    fd = _open_tools_chain(os.O_RDWR | os.O_CREAT | os.O_APPEND)
    if fd is None:
        raise audit.AuditError(f"the tools chain {path} could not be created")
    with os.fdopen(fd, "r+", encoding="utf-8") as fh:
        audit.wait_lock(fh.fileno(), fcntl.LOCK_EX, audit.LOCK_SECONDS, "the tools chain")
        fh.seek(0)
        text = fh.read()
        length = os.fstat(fh.fileno()).st_size
        audit._whole(text)
        verified = audit.verified_entries(text)
        prev, seq = (verified[-1]["hash"], verified[-1]["seq"] + 1) if verified else (audit.GENESIS, 0)
        entry = audit._entry(TOOLS_CHAIN_ID, kind, data, prev, seq)
        line = (json.dumps(entry, sort_keys=True) + "\n").encode("utf-8")
        audit._write_entry(fh.fileno(), line, length, path.parent if length == 0 else None)
    return entry


def _open_tools_chain(flags: int) -> int | None:
    """The tools chain opened with `flags`, never through a link, once it and its folder are the user's own and
    closed to other users' writes; None when it does not exist and `flags` do not create it."""
    from knight import audit

    path = tools_chain()
    try:
        info = os.lstat(path.parent)
    except FileNotFoundError:
        return None
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
        raise audit.AuditError(f"the tools chain {path} sits in {path.parent}, which is a link, not the user's own, or "
                               "writable by other users, so another user could rewrite it; make the folder owner-only")
    try:
        fd = os.open(path, flags | os.O_NOFOLLOW, 0o600)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise audit.AuditError(f"the tools chain {path} is a symbolic link; it must be the file Knight wrote") from exc
        raise
    found = os.fstat(fd)
    if not stat.S_ISREG(found.st_mode) or found.st_uid != os.getuid() or found.st_mode & 0o077:
        os.close(fd)
        raise audit.AuditError(f"the tools chain {path} is not a regular file of the user's own, readable by nobody "
                               f"else (mode {stat.S_IMODE(found.st_mode):o})")
    return fd


def in_use(now: datetime.datetime | None = None) -> list[str]:
    """Each engagement under the Knight home that may be using a tool, and why: open work (audit.open_work) or a run
    credential not yet expired at `now` (by default the current time). Work from before an engagement's close does not
    count. A chain that does not verify counts too, since
    Knight cannot tell from it that the engagement is idle. Empty when nothing is in use."""
    from knight import audit, paths

    when = now or datetime.datetime.now(datetime.UTC)
    folder = paths.home() / "audit"
    if not folder.is_dir():
        return []
    found: list[str] = []
    for chain in sorted(folder.glob("*.jsonl")):
        engagement = chain.name[: -len(".jsonl")]
        if not paths.safe_id(engagement):
            continue
        try:
            entries = audit.entries(engagement)
        except (audit.AuditError, OSError, UnicodeDecodeError, ValueError) as exc:
            found.append(f"engagement {engagement}: its audit chain does not verify ({exc}), so Knight cannot tell "
                         "whether a tool is in use there")
            continue
        # A close is refused while any work is open, so work from before it was over by the rule of that day. Read by
        # today's rule it can be open again (audit.reached_by), and nothing can settle it in a closed engagement but a halt.
        shut = audit.closed_entry(entries)
        work = [seq for seq, _ in audit.open_work(entries) if shut is None or seq > shut["seq"]]
        if work:
            found.append(f"engagement {engagement} has open work: {'entry' if len(work) == 1 else 'entries'} "
                         f"{', '.join(map(str, work))}")
        for run_id, expires in _live_credentials(entries, when):
            found.append(f"engagement {engagement} has a run credential for run {run_id} that expires at {expires}")
    return found


def _live_credentials(entries: list[dict[str, Any]], now: datetime.datetime) -> list[tuple[str, str]]:
    """Each run whose newest credential issue or renewal is not revoked and expires after `now`, with its expiry; an
    expiry that cannot be read counts as not expired."""
    held: dict[str, tuple[Any, Any]] = {}
    for e in entries:
        data = e.get("data")
        run_id = data.get("run_id") if isinstance(data, dict) else None
        if not isinstance(data, dict) or not isinstance(run_id, str):
            continue
        if e.get("kind") in ("credential_issue", "credential_renew"):
            held[run_id] = (data.get("token_id"), data.get("expires"))
        elif e.get("kind") == "credential_revoke" and run_id in held and data.get("token_id") == held[run_id][0]:
            del held[run_id]
    live: list[tuple[str, str]] = []
    for run_id, (_, expires) in held.items():
        try:
            until = datetime.datetime.fromisoformat(expires)
            if until.tzinfo is None:
                raise ValueError("no time zone")
        except (TypeError, ValueError):
            live.append((run_id, f"a time Knight cannot read, {expires!r}"))
            continue
        if until > now:
            live.append((run_id, expires))
    return live


# --- the install ---------------------------------------------------------------------------------------------------
#
# `install` takes a consent `consented` accepts and, for each tool it lists, in catalog order: fetches and verifies the
# lock's artifacts (`fetch`), builds the image from a private copy of the build folder whose tool.lock is the committed
# entry and which holds each verified artifact, re-hashed against the lock as it is copied (images.ready with
# `artifacts`), reads the image id the daemon gives it, and then writes the tool's manifest row and machine lock row
# together. A tool exempt by name (`exempt`: no identity, on NO_IDENTITY_EXEMPT) fetches nothing on the host: its lock
# is held to its folder's pins (`pin_problems`) and the build pulls what they name; its tool_installed entry says
# "exempt": EXEMPT_BY_NAME. Any other tool whose trust row pins no identity, or whose kind has no verifier, fails
# before anything is fetched for it, with the reason the consent screen gave. Every success appends `tool_installed`, carrying the manifest row,
# and every failure `tool_install_failed` naming the stage, to the tools chain. A failed tool fails alone: its manifest
# row, its machine lock row and its image stay as they were, and the next tool is installed. Nothing is ever removed:
# the previous image of a tool stays on the daemon beside the new one.
#
# An install holds INSTALL_LOCK alone (exclusive) from before its consent check to its last record, every build
# included, and each call (run.execute) holds it shared for its whole run (`call_hold`): a call waits while an install
# runs, up to audit.LOCK_SECONDS, then it refuses infra_transient, and an install refuses while a call runs, as it refuses open work and a live run credential (`in_use`), which
# it checks again under the lock after the consent.
#
# The manifest and the machine lock move together through an install record, `install_record_path`: the new contents
# of both are written to it first, then each file is replaced, and the record is removed once the tools chain holds
# the tool's tool_installed entry. A reader that finds the record reads both from it (`manifest`, `machine_lock`), so
# an install cut off at any point leaves the two as they were or as that install meant them, and the next install,
# once its consent and the in_use recheck pass, finishes the writes before it installs anything. While the record holds
# a row the chain does not (`unheld`), that tool's calls refuse UNTRUSTED; the next install writes the missing entry
# before the row counts as installed, or rolls the row back when the chain does not take it and reports that tool
# failed at "chain" (`_settle`, D2 and commit H, R2). Taking a record back keeps it while it holds such
# a row (`_restore`).

MANIFEST = "manifest.json"
INSTALL_RECORD = "install.json"
INSTALL_LOCK = "install.lock"
STAGES = ("fetch", "verify", "build", "id", "record", "chain")
MANIFEST_KEYS = ("tool", "version", "lock_entry_sha256", "context_sha256", "tag", "image_id", "daemon", "built")
# A row may also hold `links`, what each release host's TLS link agreed when the install fetched (Fetched.links): a
# list of 1 to MAX_LINKS `{"host": ..., "tls": ...}`, the tls in tlsfacts' words. A row with none holds no such key.
MAX_LINKS = 8
IMAGE_TAG = re.compile(r"knight-[a-z0-9_-]+:(?P<short>[0-9a-f]{16})")
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}")


class ManifestError(LockError):
    """The manifest, or the record of an install cut off between its writes, is unsafe or holds a row Knight refuses."""


@dataclass(frozen=True)
class ManifestRow:
    """One installed tool: its version and lock entry hash, the build context hash and tag, the image id the daemon
    gave it, the daemon it was built on (`docker`, written under the key "daemon"), and when."""

    tool: str
    version: str
    lock_entry_sha256: str
    context_sha256: str
    tag: str
    image_id: str
    docker: dict[str, str]
    built: str
    links: tuple[dict[str, Any], ...] = ()

    def as_dict(self) -> dict[str, Any]:
        row: dict[str, Any] = {"tool": self.tool, "version": self.version, "lock_entry_sha256": self.lock_entry_sha256,
               "context_sha256": self.context_sha256, "tag": self.tag, "image_id": self.image_id,
               "daemon": dict(self.docker), "built": self.built}
        if self.links:
            row["links"] = [{"host": link["host"], "tls": dict(link["tls"])} for link in self.links]
        return row


def manifest_path() -> Path:
    """`<Knight home>/tools/manifest.json`, beside the machine lock under the home `paths.home` pins."""
    return machine_lock_path().parent / MANIFEST


def install_record_path() -> Path:
    """`<Knight home>/tools/install.json`: present only while an install writes, or after one was cut off."""
    return machine_lock_path().parent / INSTALL_RECORD


def manifest() -> dict[str, ManifestRow]:
    """Each installed tool's manifest row, by tool; empty when nothing is installed.

    While an install that was cut off has left its record, the rows are the record's. Raises ManifestError, naming
    the file, as `machine_lock` refuses its file, and when a row is not exactly the keys MANIFEST_KEYS with the shape
    each takes."""
    pending = _pending()
    if pending is not None:
        return pending[0]
    path = manifest_path()
    doc = _read_private(path, "the manifest", ManifestError)
    return {} if doc is None else _manifest_rows(path, doc)


def _manifest_rows(path: Path | str, doc: object) -> dict[str, ManifestRow]:
    """The rows of a manifest, checked; raises ManifestError naming `path` on the first problem."""
    if not isinstance(doc, dict):
        raise ManifestError(f"the manifest {path} must be one JSON object of tool to manifest row")
    rows: dict[str, ManifestRow] = {}
    for tool, row in doc.items():
        at = f"the manifest {path}: the row listed under {tool}"
        if not isinstance(row, dict) or set(row) - {"links"} != set(MANIFEST_KEYS):
            keys = sorted(row) if isinstance(row, dict) else type(row).__name__
            raise ManifestError(f"{at} must hold exactly {', '.join(MANIFEST_KEYS)}, and it holds {keys}")
        wrong = [key for key in MANIFEST_KEYS if key != "daemon" and not isinstance(row[key], str)]
        where = row["daemon"]
        if not isinstance(where, dict) or set(where) != {"name", "host"} or not all(isinstance(v, str) for v in where.values()):
            wrong.append("daemon")
        if not wrong:
            tag = IMAGE_TAG.fullmatch(row["tag"])
            checks = {"tool": row["tool"] == tool and TOOL.fullmatch(tool) is not None,
                      "version": VERSION.fullmatch(row["version"]) is not None,
                      "lock_entry_sha256": SHA256.fullmatch(row["lock_entry_sha256"]) is not None,
                      "context_sha256": SHA256.fullmatch(row["context_sha256"]) is not None,
                      "tag": tag is not None and row["context_sha256"].startswith(tag.group("short")),
                      "image_id": IMAGE_ID.fullmatch(row["image_id"]) is not None,
                      "built": _timestamp(row["built"]),
                      "links": "links" not in row or _good_links(row["links"])}
            wrong = [key for key, good in checks.items() if not good]
        if wrong:
            raise ManifestError(f"{at}: {', '.join(wrong)} {'is' if len(wrong) == 1 else 'are'} not what an install "
                                "writes; remove the manifest and run knight tools install")
        rows[tool] = ManifestRow(**{key: value for key, value in row.items() if key not in ("daemon", "links")},
                                 docker=dict(where), links=tuple(row.get("links", ())))
    return rows


def _without_links(row: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in row.items() if key != "links"}


def _good_links(value: object) -> bool:
    """Whether a manifest row's `links` is 1 to MAX_LINKS `{"host": <host name>, "tls": <tlsfacts record>}`."""
    from knight import tlsfacts

    return (type(value) is list and 1 <= len(value) <= MAX_LINKS
            and all(type(link) is dict and set(link) == {"host", "tls"} and type(link["host"]) is str
                    and HOST_NAME.fullmatch(link["host"]) is not None and tlsfacts.valid(link["tls"]) for link in value))


def _timestamp(text: str) -> bool:
    try:
        return datetime.datetime.fromisoformat(text).tzinfo is not None
    except ValueError:
        return False


def _pending() -> tuple[dict[str, ManifestRow], dict[str, dict[str, Any]]] | None:
    """The manifest and machine lock rows the record of an install cut off between its writes holds, or None."""
    path = install_record_path()
    doc = _read_private(path, "the record of an install cut off between its writes", ManifestError)
    if doc is None:
        return None
    if not isinstance(doc, dict) or set(doc) != {"manifest", "lock"}:
        raise ManifestError(f"the install record {path} must hold the manifest and the machine lock an install was "
                            "writing; remove it, the manifest and the machine lock, then run knight tools install")
    try:
        rows = _machine_rows(path, doc["lock"])
    except MachineLockError as exc:
        raise ManifestError(str(exc)) from exc
    return _manifest_rows(path, doc["manifest"]), rows


def _write_both(made: dict[str, ManifestRow], rows: dict[str, dict[str, Any]]) -> None:
    """Replace the manifest with `made` and the machine lock with `rows`, then remove the install record."""
    _write_files(made, rows)
    _finish()


def _write_files(made: dict[str, ManifestRow], rows: dict[str, dict[str, Any]]) -> None:
    """Replace the manifest with `made` and the machine lock with `rows`, keeping the install record."""
    from knight import paths

    paths.replace_private(manifest_path(), canonical_lock_bytes({t: r.as_dict() for t, r in made.items()}))
    paths.replace_private(machine_lock_path(), canonical_lock_bytes(rows))


def _finish() -> None:
    """Remove the install record, once each row it holds is written and held by the tools chain."""
    from knight import paths

    install_record_path().unlink(missing_ok=True)
    paths.fsync_dir(machine_lock_path().parent)


def _record(tool: str, row: ManifestRow, entry: dict[str, Any]) -> None:
    """Write `tool`'s manifest row and machine lock row together: first the install record, holding both files whole
    as they will be, then each file. The record stays until the tools chain holds the row's tool_installed entry
    (`_install_one`), so a row the chain does not hold is never live without a record that names it (`unheld`)."""
    from knight import paths

    made = dict(manifest())
    made[tool] = row
    rows = dict(machine_lock())
    rows[tool] = entry
    _manifest_rows(manifest_path(), {t: r.as_dict() for t, r in made.items()})
    _machine_rows(machine_lock_path(), rows)
    record = {"manifest": {t: r.as_dict() for t, r in made.items()}, "lock": rows}
    paths.replace_private(install_record_path(), canonical_lock_bytes(record))
    _write_files(made, rows)


def _restore(made: dict[str, ManifestRow], rows: dict[str, dict[str, Any]]) -> None:
    """Put the manifest and the machine lock back to `made` and `rows` as `_record` writes them, the record first, so a
    reader sees the rows before the install or after it, whole, and never a mix.

    The record goes only once the tools chain holds every row in `made`, as on an install's success path: rows put
    back can include one a pending tool left, which stays refused until the next install settles it, and the record
    stays when the chain cannot be read."""
    from knight import audit, paths

    record = {"manifest": {t: r.as_dict() for t, r in made.items()}, "lock": rows}
    paths.replace_private(install_record_path(), canonical_lock_bytes(record))
    _write_files(made, rows)
    try:
        loose = _held(made, tools_entries())
    except (audit.AuditError, OSError, UnicodeDecodeError, ValueError):
        return
    if not loose:
        _finish()


def _held(made: dict[str, ManifestRow], entries: list[dict[str, Any]]) -> list[str]:
    """The tools in `made` whose row no tool_installed entry in `entries` carries, sorted."""
    carried = [{k: v for k, v in e["data"].items() if k != "exempt"} for e in entries
               if e.get("kind") == INSTALLED and isinstance(e.get("data"), dict)]
    return sorted(tool for tool, row in made.items() if row.as_dict() not in carried)


def unheld() -> list[str]:
    """The tools whose row the install record holds and the tools chain does not: no tool_installed entry carries that
    row, as an install cut off after its record and before its entry, or a "pending" one, leaves it. Their calls
    refuse UNTRUSTED (`installed_refusal`) until the next install settles the record (`_settle`); empty when there is
    no record.

    Raises ManifestError when the record cannot be trusted (`manifest`), and audit.AuditError when the tools chain
    cannot be read (`tools_entries`)."""
    pending = _pending()
    if pending is None:
        return []
    return _held(pending[0], tools_entries())


def _settle(root: Path | None = None) -> list[dict[str, Any]]:
    """Finish the writes of an install that was cut off, from its record; returns the failure of each tool it rolled
    back, empty when there is no record.

    Each row the record holds that the tools chain does not (`unheld`) gets its tool_installed entry first, so it
    counts as installed only once the chain holds it; a row whose entry the chain does not take is rolled back, taken
    out of the manifest and the machine lock, so that tool is not installed, and it is reported
    failed at "chain" with a tool_install_failed entry when the chain takes one, so the command exits 1.
    Raises ConsentError when the tools chain cannot be read or a write fails, and the record then
    stays."""
    from knight import audit

    path = install_record_path()
    pending = _pending()
    if pending is None:
        return []
    made, rows = pending
    try:
        loose = _held(made, tools_entries())
        trusted = {row.tool: row for row in trust_rows(_repo(root))} if loose else {}
        dropped: dict[str, str] = {}
        for tool in loose:
            row = trusted.get(tool)
            marker = {"exempt": EXEMPT_BY_NAME} if row is not None and exempt(row) else {}
            try:
                _tools_append(INSTALLED, made[tool].as_dict() | marker)
            except (audit.AuditError, OSError) as exc:
                dropped[tool] = str(exc)
        if dropped:
            _restore({t: r for t, r in made.items() if t not in dropped},
                     {t: r for t, r in rows.items() if t not in dropped})
        else:
            _write_both(made, rows)
    except (audit.AuditError, OSError) as exc:
        raise ConsentError(f"the install record {path} cannot be settled, so nothing is installed: {exc}; run knight "
                           "doctor, then knight tools install again") from exc
    except TrustRootError as exc:
        raise ConsentError(f"the install record {path} cannot be settled while the checkout's trust table cannot be "
                           f"read, so nothing is installed: {exc}") from exc
    return [_failed(tool, made[tool].version, "chain",
                    f"the install record {path} held {tool}'s row, and the tools chain did not take its {INSTALLED} "
                    f"entry, so the row was rolled back and {tool} is not installed by it: {why}")
            for tool, why in dropped.items()]


def _failed(tool: str, version: str, stage: str, reason: str, not_installable: bool = False) -> dict[str, Any]:
    """A tool's failed install result at `stage`, after its tool_install_failed entry; when the tools chain does not
    take the entry, the result says so and never counts as not installable, so the command still exits non-zero."""
    from knight import audit

    data = {"tool": tool, "version": version, "stage": stage, "reason": reason}
    try:
        _tools_append(INSTALL_FAILED, data)
    except (audit.AuditError, OSError) as exc:
        # The failure still stands, and the command still exits non-zero for it, whatever the screen said.
        return {"status": "failed", "not_installable": False, **data,
                "reason": f"{reason}; the tools chain did not take the {INSTALL_FAILED} entry: {exc}"}
    return {"status": "failed", "not_installable": not_installable, **data}


def install(entry: dict[str, Any], root: Path | None = None, *, docker: Daemon,
            today: datetime.date | None = None, step: Callable[[str], None] | None = None) -> list[dict[str, Any]]:
    """Install each tool consent `entry` lists, in its order, on the Docker daemon `docker`; returns one result per
    tool, after a "failed" result at "chain" for each tool whose row settling an earlier install's record rolled back
    (`_settle`). `step`, when given, is handed one line as each tool begins and one as it ends, with its place among
    the tools the install takes; a tool the screen already said it refuses is not counted and has no line.

    A result is the manifest row with "status": "installed", or the tool, version, stage (one of STAGES) and reason
    with "status": "failed" and "not_installable": True when the consent screen already said the install refuses it,
    or with "status": "pending" when a record that failed could not be taken back (`_install_one`).
    Raises ConsentError, having installed nothing, when the install lock cannot be opened, another install or a call
    is running (`call_hold`), `consented` refuses `entry`, a tool may be in use (`in_use`), an earlier install's record
    cannot be settled, or the checkout's trust table or catalog cannot be read.
    """
    fd = _open_install_lock(ConsentError)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ConsentError("another knight tools install or a call is running, so this one installs nothing; "
                               "wait for it to finish") from exc
        consented(entry, root)
        busy = in_use()
        if busy:
            raise ConsentError("a tool may be in use, so knight tools install installs nothing: " + "; ".join(busy))
        # Only once the consent and the in_use recheck pass, so an install that refuses writes nothing.
        dropped = _settle(root)
        repo = _repo(root)
        try:
            folder_of = {tool: name for name, tool in locked_folders(repo).items()}
            rows = {row.tool: row for row in trust_rows(repo)}
            catalog = _catalog_tools(repo)
        except (TrustRootError, LockError) as exc:
            raise ConsentError(f"the checkout's tools cannot be read, so nothing is installed: {exc}") from exc
        listed, also = entry["data"]["tools"], entry["data"].get("also", ())
        taken = [tool["tool"] for tool in listed if (row := rows.get(tool["tool"])) is None or refusal(row, catalog, also) is None]
        results = []
        for tool in listed:
            line = f"{taken.index(tool['tool']) + 1} of {len(taken)}: {tool['tool']} {tool['version']}" if tool["tool"] in taken else ""
            if step and line:
                step(f"{line} begins")
            done = _install_one(tool, folder_of, rows, repo, docker, today, catalog, also)
            if step and line:
                step(f"{line} ends, {'not installed' if done['status'] == 'failed' else done['status']}")
            results.append(done)
        return dropped + results
    finally:
        os.close(fd)


@contextlib.contextmanager
def call_hold() -> Iterator[None]:
    """Hold INSTALL_LOCK shared for a call's whole run (run.execute): wait first while knight tools install holds it, so
    a call never reads a manifest an install is about to replace or runs an image it is building, and keep any install
    from starting until the call returns.

    The wait is bounded (audit.LOCK_SECONDS), as the audit chain's waits are, not a plain blocking flock with no
    bound: when knight tools install holds the lock exclusive past the bound, the wait raises audit.LockTimeout,
    class infra_transient, which run.execute refuses and no run credential counts, instead of blocking the call for
    the length of every build. The wait is named in flight (observe.in_flight) so knight status shows why a queued
    call is unfinished (findings-C row 16)."""
    from knight import audit, observe

    fd = _open_install_lock(HoldError)
    try:
        with observe.in_flight("waiting on the install lock"):
            audit.wait_lock(fd, fcntl.LOCK_SH, audit.LOCK_SECONDS, "the install lock knight tools install holds")
        yield
    finally:
        os.close(fd)


class HoldError(Exception):
    """The install lock a call holds cannot be opened (`call_hold`); run.execute refuses the call, infra_fatal."""


def _open_install_lock(error: type[Exception]) -> int:
    """INSTALL_LOCK opened, never through a link; raises `error` naming the file when it cannot be."""
    from knight import paths

    path = machine_lock_path().parent / INSTALL_LOCK
    try:
        folder = paths.private_dir(path.parent)
        return os.open(folder / INSTALL_LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    except OSError as exc:
        raise error(f"the install lock {path} cannot be opened: {exc}; it must be the file Knight made, not a link, "
                    "so remove it and run the command again") from exc


def _install_one(listed: dict[str, str], folder_of: dict[str, str], rows: dict[str, TrustRow], repo: Path,
                 docker: Daemon, today: datetime.date | None, catalog: Any, also: Sequence[str] = ()) -> dict[str, Any]:
    """Install one tool the consent lists; any failure is returned, recorded in the tools chain when the chain takes
    it, and leaves its install as it was: its manifest row, its machine lock row and the images on the daemon are what
    they were before.

    A record that fails once its first write is on disk is taken back before the failure is returned, and so is one
    whose tool_installed entry the tools chain does not take, so no tool goes live that the chain does not hold.
    Only when taking it back fails too, and the manifest no longer reads as it did, is the result "pending": the
    install record names the rows the next install settles, and knight doctor names the record."""
    from knight import audit, daemons, images

    tool, version = listed["tool"], listed["version"]

    def failed(stage: str, reason: str, not_installable: bool = False) -> dict[str, Any]:
        return _failed(tool, version, stage, reason, not_installable)

    def undone(stage: str, reason: str, before: tuple[dict[str, ManifestRow], dict[str, dict[str, Any]]] | None
               ) -> dict[str, Any]:
        """Take the record back to `before`, when one was being written, and fail at `stage`; pending when the record
        cannot be taken back and the manifest and machine lock no longer read as `before`."""
        if before is not None:
            try:
                _restore(*before)
            except OSError as exc:
                try:
                    back = (manifest(), machine_lock()) == before
                except (LockError, OSError):
                    back = False
                if not back:
                    data = {"tool": tool, "version": version, "stage": stage,
                            "reason": f"{reason}; taking the record back failed too ({exc}), so the install record "
                                      f"{install_record_path()} or the manifest may hold {tool}'s new rows; run knight "
                                      "doctor, then knight tools install again"}
                    return {"status": "pending", "not_installable": False, **data}
        return failed(stage, reason)

    row, name = rows.get(tool), folder_of.get(tool)
    if row is None or name is None:
        return failed("fetch", f"{tool} has no trust row or build folder in this checkout now, so nothing is fetched")
    refused = refusal(row, catalog, also)
    if refused is not None:
        return failed("fetch", refused, True)
    try:
        lock_entry = read_lock(name, repo)
    except LockError as exc:
        return failed("fetch", str(exc))
    if lock_sha256(lock_entry) != listed["lock_entry_sha256"]:
        return failed("fetch", f"{layout.place(name)}/{LOCK} moved after the consent, so nothing is fetched; run knight tools "
                      "install again to read the new screen")
    fetched: dict[str, Path] = {}
    lock = canonical_lock_bytes(lock_entry)
    context: str | None = None
    if exempt(row) and (early := cooldown(lock_entry, row, today or datetime.datetime.now(datetime.UTC).date())):
        return failed("fetch", early)
    # An installed Knight reads an npm tool's package dates from its archive, whose read fails on a fault, or once a newer
    # install replaced it.
    try:
        if exempt(row) and (early := npm_cooldown(packed.tree(repo, layout.place(name)), row, today or datetime.datetime.now(datetime.UTC).date())):
            return failed("fetch", early)
    except packed.PackedError as exc:
        return failed("fetch", str(exc))
    if exempt(row):
        # No signer to check: the consented lock must name what the folder builds from, which the build then pulls
        # by digest or installs by hash. Nothing is fetched on the host. The context is hashed before the pins are
        # read and again after, and the build's private copy must hash to it too (images._build), so the build reads
        # only what was checked.
        try:
            context = images.source_sha256(name, repo, lock=lock)
            found = pin_problems(packed.tree(repo, layout.place(name)), lock_entry, row)
            after = images.source_sha256(name, repo, lock=lock)
        except (images.ImageError, OSError) as exc:
            return failed("build", str(exc))
        if not found and after != context:
            found = [f"build folder {name} changed while its pins were checked: it hashed to {context[:12]} before and "
                     f"{after[:12]} after, so nothing was built; run knight tools install again"]
        if found:
            return failed("verify", "; ".join(found))
    else:
        try:
            fetched = fetch(lock_entry, row, today=today)
        except VerifyError as exc:
            return failed("verify", str(exc))
        except FetchError as exc:
            return failed("fetch", str(exc))
        except OSError as exc:
            # A folder, temp file or rename on this machine that failed while the artifacts were fetched and kept.
            return failed("fetch", f"{tool}'s artifacts cannot be fetched and kept on this machine: {exc}")
    try:
        if context is None:
            context = images.source_sha256(name, repo, lock=lock)
        tag = images.ready(name, repo, daemon=docker, bound=images.build_ref(name, context), lock=lock,
                           artifacts=tuple(fetched), installing=True)
    except (images.ImageError, daemons.DaemonError, OSError) as exc:
        # The tools chain takes the build's own reason before the address is asked again, so nothing that look meets can lose it.
        done = failed("build", str(exc))
        return {**done, "reason": done["reason"] + _asked_again(str(exc), lock_entry, row)}
    try:
        image = images.image_id(tag, daemon=docker)
    except (images.ImageError, daemons.DaemonError, OSError) as exc:
        return failed("id", str(exc))
    if image is None:
        return failed("id", f"the Docker daemon {docker.name} has no image {tag} after it was built or found")
    made = ManifestRow(tool=tool, version=lock_entry["version"], lock_entry_sha256=lock_sha256(lock_entry),
                       context_sha256=context, tag=tag, image_id=image, docker={"name": docker.name, "host": docker.host},
                       built=datetime.datetime.now(datetime.UTC).isoformat(timespec="seconds"),
                       links=getattr(fetched, "links", ()))
    before = None
    try:
        rows_before, lock_before = manifest(), machine_lock()
        held = rows_before.get(tool)
        if held is not None and _without_links(held.as_dict()) | {"built": made.built} == _without_links(made.as_dict()):
            # The same image, found on the daemon as it was installed: the row keeps the time it was built, and takes
            # what this fetch's links agreed.
            made = replace(made, built=held.built)
        if held != made or lock_before.get(tool) != lock_entry:
            before = (rows_before, lock_before)
            _record(tool, made, lock_entry)
    except LockError as exc:
        # A manifest or machine lock Knight refuses fails this tool alone, before anything is written.
        return failed("record", f"{tool}'s image {tag} was built, and its install cannot be recorded: {exc}")
    except OSError as exc:
        # A write that failed: whatever reached the disk is taken back first.
        return undone("record", f"{tool}'s image {tag} was built, and its install cannot be recorded: {exc}", before)
    try:
        # Chain before effect: the record is taken back unless the chain holds the install.
        _tools_append(INSTALLED, made.as_dict() | ({"exempt": EXEMPT_BY_NAME} if exempt(row) else {}))
    except (audit.AuditError, OSError) as exc:
        return undone("chain", f"{tool}'s image {tag} was built and recorded, and the tools chain did not take its "
                      f"{INSTALLED} entry, so its record is taken back: {exc}", before)
    if before is not None:
        # The record this tool wrote goes once the chain holds every row in it. A row a pending tool left (`undone`)
        # keeps it, so that tool stays refused until the next install settles it; a record left behind for any other
        # reason refuses nothing the chain holds, and the next install settles it too.
        try:
            if not unheld():
                _finish()
        except (LockError, audit.AuditError, OSError):
            pass
    return {"status": "installed", **made.as_dict()}


# --- the run-time check --------------------------------------------------------------------------------------------
#
# A call to a third-party tool runs only on the image knight tools install built and recorded. run._execute reads the
# id the Docker daemon gives each image the call readied, and before any claim or spend it asks `installed_refusal`
# for the tool's image and, for a lab name lookup, the resolver's. An image built from a folder with no tool.lock
# (guard, osint, replay) is Knight's own, built on demand, and is not held against the manifest. Nothing here runs an
# image or names one by id: the containers still run by tag (GA-032).

# The reason codes, each the start of a refusal's reason. run._execute writes NOT_INSTALLED as failure class operator,
# which no run credential counts, and ID_MOVED and UNTRUSTED as policy, which it counts (decision 0039, notes of
# 2026-11-03, 2026-11-05 and 2026-12-22). NOT_INSTALLED has three causes for a tool's own image: no manifest file, no
# manifest row for the build context, and a row whose tag the Docker daemon holds no image for (a prune or a Docker reset). A tool's second image adds its own (`second_image_refusal`): the operator's yes to the tool does not
# stand or covers another lock, the tool is not installed from its folder as it stands, or either folder is not the one
# reviewed.
NOT_INSTALLED = "tool_not_installed"
# Supply state that exists and that Knight cannot trust: a manifest, machine lock or install record that is a link,
# has a mode or owner other users could use, holds a row an install never writes or is torn, or a lock Knight refuses.
# It can mean tampering, so it is counted, and a run never retries a tampered tool for free.
UNTRUSTED = "tool_state_untrusted"
# Reserved: the alert code image_id_moved, raised to the operator when a call refuses on an image whose
# id moved since install, since that can mean tampering. Knight has no alert code table yet, so the code is held here.
ID_MOVED = "image_id_moved"
BUILD_REF = re.compile(r"build:(?P<folder>[a-z0-9_-]+)@(?P<context>[0-9a-f]{64})")


def untrusted(exc: LockError) -> str:
    """The reason a call refuses on supply state that exists and cannot be trusted (`exc`): UNTRUSTED, then `exc`."""
    return f"{UNTRUSTED}: {exc}"


def locked_build(bound: str, root: Path | None = None) -> bool:
    """Whether the image `bound` names, as exec_sha256 names it (`build:<folder>@<context>`), is built from a folder
    that carries a tool.lock: a third-party tool's image, which only knight tools install builds."""
    found = BUILD_REF.fullmatch(bound)
    if found is None:
        return False
    committed = layout.folder(found.group("folder"), _repo(root)) / LOCK
    return committed.is_symlink() or committed.exists()


def installed_refusal(bound: str, image_id: str | None, root: Path | None = None) -> str | None:
    """Why a call must not run on the image `bound` names (as exec_sha256 names it, `build:<folder>@<context>`), given
    `image_id`, the id the daemon gives that image now; None when the call may run.

    None for a pinned image and for a folder with no tool.lock. For a folder that carries one, the reason starts with
    NOT_INSTALLED when there is no manifest, it holds no row for the folder at that context, or the row is there and
    the daemon holds no image under its tag (`image_id` None), with UNTRUSTED when the manifest or an install record
    exists and Knight refuses it (ManifestError), or the install record holds a row for the folder that the tools chain
    does not (`unheld`, D2), and with ID_MOVED when the daemon holds an image under the tag whose id is
    not the row's; each names knight tools install."""
    from knight import audit

    found = BUILD_REF.fullmatch(bound)
    if found is None or not locked_build(bound, root):
        return None
    folder, context = found.group("folder"), found.group("context")
    shown = f"build folder {folder} at {context[:12]}"
    try:
        rows = manifest()
    except ManifestError as exc:
        return f"{UNTRUSTED}: {shown} cannot be checked against the manifest: {exc}; nothing was run"
    try:
        loose = unheld()
    except (ManifestError, audit.AuditError, OSError, UnicodeDecodeError, ValueError) as exc:
        # A chain with a byte that is not UTF-8, or a line that is not JSON, cannot be trusted either.
        return (f"{UNTRUSTED}: {shown} cannot be checked against the tools chain {tools_chain()} while the install "
                f"record {install_record_path()} is there: {exc}; nothing was run, so run knight tools install")
    if any(r.tool in loose and r.tag.startswith(f"knight-{folder}:") for r in rows.values()):
        return (f"{UNTRUSTED}: the install record {install_record_path()} holds a row for {shown}'s tool that the "
                f"tools chain {tools_chain()} has no {INSTALLED} entry for, so it is not installed until the chain holds "
                "it; nothing was run, so run knight tools install to settle the record")
    tag = f"knight-{folder}:{context[:16]}"
    row = next((r for r in rows.values() if r.context_sha256 == context and r.tag == tag), None)
    if row is None:
        return (f"{NOT_INSTALLED}: {shown} has no row in the manifest {manifest_path()}, so this third-party tool was "
                "not installed at this version; nothing was run, so run knight tools install")
    if image_id is None:
        # A missing image runs nothing, and a tamperer plants an image rather than removing one: an image put back under
        # the tag is present with a new id, which ID_MOVED below still refuses (findings-C row 15).
        return (f"{NOT_INSTALLED}: {shown} has a row in the manifest {manifest_path()} for {row.tool} {row.version}, "
                f"and the Docker daemon holds no image under its tag {tag}, as after a prune or a Docker reset; nothing "
                "was run, so run knight tools install")
    if row.image_id != image_id:
        return (f"{ID_MOVED}: the Docker daemon gives {shown} the id {image_id}, and the manifest {manifest_path()} recorded "
                f"{row.image_id} when {row.tool} {row.version} was installed; nothing was run, so run knight tools "
                "install to build it again")
    return None


class SecondImageError(Exception):
    """config/supply/second-images.yaml cannot be read or breaks a rule, or a folder it names cannot be hashed."""


def folder_sha256(path: Path) -> str:
    """The source hash of the build folder at `path`, as images.source_sha256 gives it for a folder that takes no file from
    elsewhere: each file's path and bytes, each after its length. For the repository checker, which cannot import
    knight.images; tests/test_supply_install.py holds the two equal. Raises SecondImageError on a symbolic link, cached
    bytecode or a .dockerignore, which images refuses too."""
    digest = hashlib.sha256(b"knight-tree/2\n")
    for parts, file in sorted((f.relative_to(path).parts, f) for f in path.rglob("*")):
        shown = "/".join(parts)
        if "__pycache__" in parts or file.name == ".dockerignore" or file.is_symlink():
            raise SecondImageError(f"{path.name}/ holds {shown}, which no build folder may hold, so delete it")
        if file.is_file():
            name, content = shown.encode(), file.read_bytes()
            digest.update(len(name).to_bytes(8, "big") + name + len(content).to_bytes(8, "big") + content)
    return digest.hexdigest()


def second_image_pins(root: Path | None = None) -> dict[str, dict[str, Any]]:
    """Each row of config/supply/second-images.yaml by its folder: `source_sha256`, the folder's source hash a person
    reviewed; `beside`, the folder that holds the tool's lock; and `pins`, the SHA-256 of that folder's PIN_FILES as they
    stood then. The rows are SECOND_IMAGES exactly. Raises SecondImageError on anything else."""
    path = folder(root) / SECOND_TABLE
    try:
        if path.is_symlink():
            raise SecondImageError(f"{SECOND_SHOWN} is a symbolic link; make it a real file")
        loader = _Loader(path.read_bytes().decode("utf-8"))
        try:
            doc = loader.get_single_data()
        finally:
            loader.dispose()
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise SecondImageError(f"cannot read {SECOND_SHOWN}: {' '.join(str(exc).split())}") from exc
    if not isinstance(doc, dict) or set(doc) != {"format", "images"} or doc["format"] != SECOND_FORMAT:
        raise SecondImageError(f"{SECOND_SHOWN} must be a mapping of format, {SECOND_FORMAT}, and images, and nothing else")
    rows = doc["images"]
    if not isinstance(rows, dict) or set(rows) != set(SECOND_IMAGES):
        raise SecondImageError(f"{SECOND_SHOWN}: images must name {', '.join(sorted(SECOND_IMAGES))}, and nothing else")
    for name, row in rows.items():
        if not isinstance(row, dict) or set(row) != {"source_sha256", "beside", "pins"} or row["beside"] != SECOND_IMAGES[name]:
            raise SecondImageError(f"{SECOND_SHOWN}: {name} must hold source_sha256, beside, which is {SECOND_IMAGES[name]}, and pins")
        pins = row["pins"]
        if not isinstance(pins, dict) or set(pins) != set(PIN_FILES):
            raise SecondImageError(f"{SECOND_SHOWN}: {name}'s pins must name {', '.join(PIN_FILES)}, and nothing else")
        if not all(isinstance(v, str) and SHA256.fullmatch(v) for v in (row["source_sha256"], *pins.values())):
            raise SecondImageError(f"{SECOND_SHOWN}: each hash of {name} must be a SHA-256, 64 lower-case hexadecimal characters")
    return rows


def second_image_difference(name: str, source: str, root: Path | None = None) -> str | None:
    """Where build folder `name`, a third-party tool's second image (SECOND_IMAGES) whose source hash is `source`, is not
    the folder a person reviewed beside the tool's own, or None (config/supply/second-images.yaml).

    No file is read for what it means, since three readings of the Dockerfile each missed a form Docker takes. Any byte
    moved in the folder is a difference, and so is one in a file of the tool's folder that pins its base image or its
    packages (PIN_FILES). Only the checkout is read, so the repository checker gives the same answer. That the two name the same base and
    packages is what the person who writes the hash vouches for; check_repo's check_extra_builds helps them see it."""
    try:
        row = second_image_pins(root)[name]
    except SecondImageError as exc:
        return str(exc)
    if source != row["source_sha256"]:
        return f"{layout.place(name)}/ hashes to {source}, and {SECOND_SHOWN} holds {row['source_sha256']}"
    first = row["beside"]
    for file in PIN_FILES:
        path = packed.tree(_repo(root), layout.place(first)) / file
        try:
            found = None if path.is_symlink() else hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError:
            found = None
        if found is None:
            return f"{layout.place(first)}/{file} is missing, a link or cannot be read, and {SECOND_SHOWN} holds {row['pins'][file]}"
        if found != row["pins"][file]:
            return f"{layout.place(first)}/{file} has SHA-256 {found}, and {SECOND_SHOWN} holds {row['pins'][file]}"
    return None


def second_image_refusal(name: str, source: str, bound: str, root: Path | None = None) -> str | None:
    """Why build folder `name`, a third-party tool's second image (SECOND_IMAGES), may be neither built nor run, given
    `source`, the source hash of that folder its image is tagged and built by, and `bound`, the build ref of the tool's own folder as it stands (`build:<folder>@<context>`); None when it may.

    First it must be the folder a person reviewed beside the tool's own (`second_image_difference`): what the operator said
    yes to is the tool's folder, and nothing else holds the two together on this machine. Then it may while the newest answer in the tools
    chain is a consent whose list holds the tool's manifest row, at its version and lock entry, and that row is for
    `bound`'s context: the operator said yes to these packages, no later no stands, and `install` held the lock to its
    pins and its cooldown, which nothing does for the second folder. A decline takes the consent back for it at once,
    though the tool's own image goes on by its manifest row (`installed_refusal`). The reason starts with NOT_INSTALLED, or with UNTRUSTED when the manifest, the install
    record or the tools chain is there and cannot be trusted. Raises LockError when the tool's lock cannot be read."""
    from knight import audit

    found = BUILD_REF.fullmatch(bound)
    if found is None:
        raise LockError(f"{bound} is not a build ref")
    first = found.group("folder")
    tool = read_lock(first, root)["tool"]
    shown = f"build folder {name}, {tool}'s second image,"
    end, mend = "nothing was built or run, so run knight tools install", "restore the files from the repository"
    apart, machine = second_image_difference(name, source, root), effective_lock(first, root)
    if apart is None and machine is not None and machine != (layout.folder(first, _repo(root)) / LOCK).read_bytes():
        # The yes covers the lock the tool is built from, and a machine lock's row takes the committed one's place there.
        apart = f"{layout.place(first)}/{LOCK} is not the one the machine lock {machine_lock_path()} builds {tool} from"
        mend = f"remove its {tool} row and run knight tools install"
    if apart is not None:
        return (f"{NOT_INSTALLED}: {shown} is not the folder reviewed beside {layout.place(first)}/: {apart}; nothing was built or run, so "
                f"{mend}")
    try:
        row, loose, chain = manifest().get(tool), unheld(), tools_entries()
    except (ManifestError, audit.AuditError, OSError, UnicodeDecodeError, ValueError) as exc:
        return (f"{UNTRUSTED}: {shown} cannot be checked against the tools chain {tools_chain()} and the manifest "
                f"{manifest_path()}: {exc}; nothing was built or run")
    answer = next((e for e in reversed(chain) if e.get("kind") in ANSWERS), None)
    if answer is None:
        return f"{NOT_INSTALLED}: {shown} needs your yes to {tool}, and the tools chain {tools_chain()} holds no answer; {end}"
    if answer["kind"] != CONSENT:
        return (f"{NOT_INSTALLED}: {shown} needs your yes to {tool}, and the newest answer in the tools chain "
                f"{tools_chain()} is a no ({answer['kind']}); {end}")
    if tool in loose:
        return (f"{UNTRUSTED}: {shown} waits for {tool}'s install record {install_record_path()} to be settled: the tools "
                f"chain {tools_chain()} has no {INSTALLED} entry for its row; {end}")
    if row is None or row.context_sha256 != found.group("context"):
        return f"{NOT_INSTALLED}: {shown} needs {tool} installed, and it is not installed from {layout.place(first)}/ as it stands; {end}"
    listed = answer["data"].get("tools") if isinstance(answer.get("data"), dict) else None
    if not isinstance(listed, list) or {"tool": tool, "version": row.version, "lock_entry_sha256": row.lock_entry_sha256} not in listed:
        return (f"{NOT_INSTALLED}: {shown} needs your yes to {tool} {row.version} as it is installed, and the newest consent "
                f"in the tools chain {tools_chain()} covers another lock of {tool}; {end}")
    return None


# --- the tool set an engagement records ----------------------------------------------------------------------------
#
# Each engagement's audit chain names the tools in force when its calls ran: a `tool_set` entry, written by
# `record_tool_set` through audit.append before a call's claim or spend (run._execute) and before a lookup's start
# (osint._execute), whenever the chain's last `tool_set` names another lock hash or another image id for any tool, or
# there is none. When the tools in force cannot be named (ToolSetError: a machine lock, manifest or tools chain Knight
# cannot read), a call that runs a third-party image refuses (`locked_build`), as UNTRUSTED when the tools chain exists
# and cannot be trusted, and a lookup and a call on Knight's own images go on with no entry. That covers only this entry: a call whose exec_sha256 holds a third-party member, the
# nmap resolver that a profile with no resolve step of its own carries included (so the replay and OSINT profiles),
# depends on that member's supply state, and binding.members refuses it UNTRUSTED when the machine lock or an install
# record cannot be trusted. Its data is
# `tool_set`: the lock hash, each third-party tool's version, lock entry hash and installed image id, and the tools
# chain's head. It names no target, address or path, and changes no fact a plan rests on (decision.NO_FACT).

TOOL_SET = "tool_set"
# The longest `tool_set` chain line Knight writes, measured as audit.append writes it, newline included, so the line
# stays under 16 kibibytes (`record_tool_set`).
MAX_TOOL_SET = (16 << 10) - 1


class ToolSetError(LockError):
    """The tools in force cannot be named: a lock, the machine lock, the manifest or the tools chain cannot be read,
    or the entry's chain line would be longer than MAX_TOOL_SET. Its message starts with UNTRUSTED when the tools chain
    exists and cannot be trusted, and run._execute then refuses as policy."""


class _Current(Exception):
    """Raised inside the append check when the chain's last `tool_set` already names the lock hash and image ids."""


def tool_set(root: Path | None = None) -> dict[str, Any]:
    """The `tool_set` data for the checkout (`root`) and the Knight home as they are now.

    `lock_sha256` is the SHA-256 of every third-party tool's lock entry in force, by tool, as canonical lock bytes: the
    machine lock's row where it holds one, else the committed tool.lock, so with no machine lock it is the consent
    screen's lock hash. Each tool's `image_id` is the manifest row's when that row was installed from the entry in
    force, else None. `tools_chain` is the tools chain's last entry's seq and hash, or None when it has none. Raises
    ToolSetError."""
    from knight import audit

    repo = _repo(root)
    try:
        entries: dict[str, dict[str, Any]] = {}
        for folder, tool in locked_folders(repo).items():
            row = effective_lock(folder, repo)
            entries[tool] = json.loads(row) if row is not None else read_lock(folder, repo)
        installed = manifest()
    except (TrustRootError, LockError, OSError, UnicodeDecodeError, ValueError) as exc:
        raise ToolSetError(f"the tools in force cannot be named, so no call runs: {exc}") from exc
    try:
        chain = tools_entries()
    except audit.LockTimeout as exc:
        # Held by another writer: Knight's own state, and the refusal carries the LockTimeout's class.
        raise ToolSetError(f"the tools chain {tools_chain()} cannot be read, so the tools in force cannot be named and no "
                           f"call runs: {exc}") from exc
    except (audit.AuditError, UnicodeDecodeError, ValueError) as exc:
        # A chain that exists and cannot be trusted (a link, a mode or owner others could use, a break, a line that is
        # not text or JSON) is supply state Knight cannot trust, UNTRUSTED, as at every other site.
        raise ToolSetError(f"{UNTRUSTED}: the tools chain {tools_chain()} cannot be trusted, so the tools in force "
                           f"cannot be named and no call runs: {exc}") from exc
    except OSError as exc:
        raise ToolSetError(f"the tools chain {tools_chain()} cannot be read, so the tools in force cannot be named and no "
                           f"call runs: {exc}") from exc
    tools: dict[str, dict[str, Any]] = {}
    for tool, entry in sorted(entries.items()):
        held = installed.get(tool)
        sha = lock_sha256(entry)
        tools[tool] = {"version": entry["version"], "lock_entry_sha256": sha,
                       "image_id": held.image_id if held is not None and held.lock_entry_sha256 == sha else None}
    data = {"lock_sha256": hashlib.sha256(canonical_lock_bytes(entries)).hexdigest(), "tools": tools,
            "tools_chain": {"seq": chain[-1]["seq"], "hash": chain[-1]["hash"]} if chain else None}
    return data


def _image_ids(data: Any) -> dict[str, Any] | None:
    """Each tool's image_id in a `tool_set` entry's data, or None when the data does not have that shape."""
    if not isinstance(data, dict) or not isinstance(data.get("tools"), dict):
        return None
    if not all(isinstance(held, dict) for held in data["tools"].values()):
        return None
    return {tool: held.get("image_id") for tool, held in data["tools"].items()}


def tool_set_due(entries: list[dict[str, Any]], data: dict[str, Any]) -> bool:
    """Whether a chain, as its verified `entries`, takes the `tool_set` `data` (`tool_set`): when it has none, or its
    last one names another lock hash or another image id for any tool. So the entry is written again after an install
    or a reinstall under the same lock, and a call's record names the image that ran."""
    last = next((e for e in reversed(entries) if e.get("kind") == TOOL_SET), None)
    if last is None or not isinstance(last.get("data"), dict):
        return True
    return last["data"].get("lock_sha256") != data["lock_sha256"] or _image_ids(last["data"]) != _image_ids(data)


def record_tool_set(engagement: str, root: Path | None = None) -> dict[str, Any] | None:
    """Append `engagement`'s `tool_set` entry when it is due (`tool_set_due`), and return it; None when the chain's
    last one already names the lock hash and every tool's image id.

    Decided under the chain's lock, so two calls at one moment write one entry. Raises ToolSetError when the tools in
    force cannot be named, and audit.AuditError (audit.LockTimeout among them) when the chain cannot take the entry,
    a closed engagement's included."""
    from knight import audit

    data = tool_set(root)

    def due(entries: list[dict[str, Any]]) -> str | None:
        if not tool_set_due(entries, data):
            raise _Current
        # The line as audit.append writes it, with the seq and prev it takes under this same lock. The time and the
        # hash stand in at the fixed widths audit writes them (a microsecond UTC time, a SHA-256 in hex), so measuring
        # reads no clock.
        prev, seq = (entries[-1]["hash"], entries[-1]["seq"] + 1) if entries else (audit.GENESIS, 0)
        line = {"seq": seq, "time": "0000-00-00T00:00:00.000000Z", "engagement": engagement, "kind": TOOL_SET,
                "prev": prev, "data": data, "sync": "full", "hash": "0" * 64}
        size = len((json.dumps(line, sort_keys=True) + "\n").encode("utf-8"))
        if size > MAX_TOOL_SET:
            raise ToolSetError(f"the tool set's chain line is {size} bytes, longer than the {MAX_TOOL_SET} a chain "
                               "entry takes, so no call runs")
        return None

    try:
        return audit.append(engagement, TOOL_SET, data, check=audit.not_closed(engagement, due))
    except _Current:
        return None
