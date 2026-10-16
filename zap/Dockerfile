# Knight's ZAP baseline image: ZAP's own image cut down to the spider and the
# passive scanner, with a small wrapper (baseline.py) that prints ZAP's JSON
# report on stdout. Upstream: https://github.com/zaproxy/zaproxy (Apache-2.0).
# Base pinned by the digest of its multi-platform index (linux/amd64 and
# linux/arm64), so the same line builds on an Apple Silicon Mac and on an x86
# CI runner. Knight builds this locally and tags it by the hash of this folder.
#
# harden.py runs at build time, in exec form so no shell is needed:
# `strip` keeps only the add-ons the spider and the passive scanner need
# (an allow list: no active scan rules, no fuzzer, no OpenAPI, SOAP, GraphQL
# or Postman importer, no automation, requester or retest, no browsers or
# script runners) and removes every shell, interpreter but python3, JDK tool
# but java, compiler, package manager and network tool, and the bundled
# Firefox and Webswing desktop; `check` then fails the build if any of them is
# still there or any add-on left declares an active scan rule. The call home
# add-on stays because ZAP refuses to start without it; `-silent` turns it off
# and the egress guard drops anything it would send.
FROM ghcr.io/zaproxy/zaproxy:2.17.0@sha256:7aaa659b0d43078febd82e29bad112285c370727e86ab8340444220e17d9f0d2
USER root
COPY --chmod=0555 baseline.py harden.py /opt/knight/
RUN ["/usr/bin/python3", "-B", "/opt/knight/harden.py", "strip"]
RUN ["/usr/bin/python3", "-B", "/opt/knight/harden.py", "check"]
USER 65534:65534
ENTRYPOINT ["/opt/knight/baseline.py"]
