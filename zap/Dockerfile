# Knight's ZAP baseline image: ZAP's own image cut down to the spider and the
# passive scanner, with a small wrapper (baseline.py) that prints ZAP's JSON
# report on stdout. Upstream: https://github.com/zaproxy/zaproxy (Apache-2.0).
# Base pinned by the digest of its multi-platform index (linux/amd64 and
# linux/arm64), so the same line builds on an Apple Silicon Mac and on an x86
# CI runner. Knight builds this locally and tags it by the hash of this folder.
#
# harden.py runs at build time, in exec form so no shell is needed. `strip`
# keeps two allow lists and removes everything else: eleven add-on files, each
# pinned by SHA-256 (the spider, the passive scanner and its rules, reports and
# their dependencies, so no active scan rule, fuzzer, OpenAPI, SOAP, GraphQL or
# Postman importer, automation, requester, retest, browser or script runner),
# and three programs in the command folders (java, python3, python3.11). It
# also removes every other program anywhere on the filesystem but the JRE's
# own helpers and this folder's two scripts, the compilers' folders, the
# pip-installed packages (the AWS command line among them), Firefox and the
# Webswing desktop. `check` then fails the build if anything outside either
# list is left, an add-on file does not match its pin, or an add-on declares
# an active scan rule. The call home add-on stays because ZAP refuses to start
# without it; `-silent` turns it off and the egress guard drops anything it
# would send.
FROM ghcr.io/zaproxy/zaproxy:2.17.0@sha256:5ccfff9a411743ab2615136a2edd7416bec9ce41572fa94e935df38c14adb2b6
USER root
COPY --chmod=0555 baseline.py harden.py /opt/knight/
RUN ["/usr/bin/python3", "-B", "/opt/knight/harden.py", "strip"]
RUN ["/usr/bin/python3", "-B", "/opt/knight/harden.py", "check"]
USER 65534:65534
ENTRYPOINT ["/opt/knight/baseline.py"]
