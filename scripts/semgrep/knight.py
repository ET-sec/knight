# Planted cases for scripts/semgrep/knight.yml. Never imported or run: `semgrep --test` reads it, and the scan of
# the tree and ruff leave it out. Each case sits under a comment that names its rule, after the word ruleid for a
# line the rule must catch and after the word ok for a line it must leave alone.
import asyncio
import os
import pickle
import shutil
import ssl
import subprocess
import tarfile
import tempfile
import zipfile
from subprocess import Popen, run

import requests
import yaml

from knight import daemons

argv = ["nmap", "-sV", "192.0.2.10"]
text = "a: 1"

# ruleid: knight.subprocess-shell
subprocess.run("nmap -sV 192.0.2.10", shell=True, timeout=60, check=False)
# ruleid: knight.subprocess-shell
asyncio.create_subprocess_shell("nmap -sV 192.0.2.10")
# ruleid: knight.subprocess-shell
run("nmap -sV 192.0.2.10", shell=True, timeout=60, check=False)
# ruleid: knight.subprocess-shell
Popen("nmap -sV 192.0.2.10", shell=True)
# ok: knight.subprocess-shell
subprocess.run(argv, shell=False, timeout=60, check=False)

# ruleid: knight.os-shell
os.system("nmap -sV 192.0.2.10")
# ok: knight.os-shell
os.getcwd()

# ruleid: knight.eval-exec
eval(text)
# ruleid: knight.eval-exec
exec(text)
# ok: knight.eval-exec
ast_value = __import__("ast").literal_eval("[1, 2]")

# ruleid: knight.unsafe-load
pickle.loads(b"")
# ruleid: knight.unsafe-load
yaml.load(text, Loader=yaml.Loader)
# ruleid: knight.unsafe-load
yaml.unsafe_load(text)
# ok: knight.unsafe-load
yaml.safe_load(text)
# ok: knight.unsafe-load
yaml.load(text, Loader=yaml.SafeLoader)
# ruleid: knight.unsafe-load
yaml.Loader(text).get_single_data()
# ruleid: knight.unsafe-load
yaml.UnsafeLoader(text)
# ruleid: knight.unsafe-load
yaml.FullLoader(text)
# ruleid: knight.unsafe-load
yaml.CLoader(text)
# ruleid: knight.unsafe-load
yaml.CUnsafeLoader(text)
# ruleid: knight.unsafe-load
yaml.CFullLoader(text)
# ruleid: knight.unsafe-load
yaml.loader.Loader(text)
# ruleid: knight.unsafe-load
yaml.loader.UnsafeLoader(text)
# ruleid: knight.unsafe-load
yaml.loader.FullLoader(text)
# ruleid: knight.unsafe-load
yaml.cyaml.CLoader(text)
# ruleid: knight.unsafe-load
yaml.cyaml.CUnsafeLoader(text)
# ruleid: knight.unsafe-load
yaml.cyaml.CFullLoader(text)
# ok: knight.unsafe-load
yaml.SafeLoader(text).get_single_data()
# ok: knight.unsafe-load
yaml.CSafeLoader(text)


class _PlainLoader(yaml.Loader):
    pass


class _FastLoader(yaml.CFullLoader):
    pass


class _UnsafeLoader(yaml.UnsafeLoader):
    pass


class _FullLoader(yaml.loader.FullLoader):
    pass


class _CLoader(yaml.cyaml.CLoader):
    pass


class _CUnsafeLoader(yaml.CUnsafeLoader):
    pass


class _Loader(yaml.SafeLoader):
    pass


# ruleid: knight.unsafe-load
_PlainLoader(text).get_single_data()
# ruleid: knight.unsafe-load
_FastLoader(text)
# ruleid: knight.unsafe-load
_UnsafeLoader(text)
# ruleid: knight.unsafe-load
_FullLoader(text)
# ruleid: knight.unsafe-load
_CLoader(text)
# ruleid: knight.unsafe-load
_CUnsafeLoader(text)
# ok: knight.unsafe-load
_Loader(text).get_single_data()

with tarfile.open("tool.tar") as tar:
    # ruleid: knight.archive-extract
    tar.extractall("out")
    # ok: knight.archive-extract
    tar.extractall("out", filter="data")
with zipfile.ZipFile("tool.zip") as archive:
    # ruleid: knight.archive-extract
    archive.extractall("out")
# ruleid: knight.archive-extract
shutil.unpack_archive("tool.tar", "out")

# ruleid: knight.tls-unverified
requests.get("https://example.com", verify=False, timeout=10)
context = ssl.create_default_context()
# ruleid: knight.tls-unverified
context.check_hostname = False
# ruleid: knight.tls-unverified
context.verify_mode = ssl.CERT_NONE
# ruleid: knight.tls-unverified
ssl._create_unverified_context()
# ruleid: knight.tls-unverified
ssl._create_default_https_context = ssl._create_unverified_context
# ruleid: knight.tls-unverified
make_context = ssl._create_unverified_context
session = requests.Session()
# ruleid: knight.tls-unverified
session.verify = False
# ok: knight.tls-unverified
session.verify = "/etc/ssl/certs/ca-certificates.crt"
# ok: knight.tls-unverified
requests.get("https://example.com", timeout=10)

# ruleid: knight.tempfile-mktemp
tempfile.mktemp()
# ok: knight.tempfile-mktemp
tempfile.mkstemp()

# ruleid: knight.subprocess-timeout
subprocess.run(argv, check=False)
# ruleid: knight.subprocess-timeout
subprocess.check_output(argv)
# ruleid: knight.subprocess-timeout
run(argv, check=False)
# ruleid: knight.subprocess-timeout
subprocess.run(argv, timeout=None, check=False)
# ruleid: knight.subprocess-timeout
run(argv, timeout=None, check=False)
# ok: knight.subprocess-timeout
subprocess.run(argv, timeout=60, check=False)
# ok: knight.subprocess-timeout
run(argv, timeout=60, check=False)

daemon = daemons.lanes()
# ruleid: knight.no-container-logs
daemon.argv("logs", "knight-guard")
# ok: knight.no-container-logs
daemon.argv("exec", "knight-guard", "/bin/sh", "/usr/local/bin/guard.sh", "ready")
