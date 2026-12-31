# Knight's ZAP baseline image: ZAP's own image cut down to the spider and the
# passive scanner, with a small wrapper (baseline.py) that prints ZAP's JSON
# report on stdout. Upstream: https://github.com/zaproxy/zaproxy (Apache-2.0).
# Base pinned by the digest of its multi-platform index (linux/amd64 and
# linux/arm64), so the same line builds on an Apple Silicon Mac and on an x86
# CI runner. Knight builds this locally and tags it by the hash of this folder.
#
# harden.py runs at build time in its baseline mode, in exec form so no shell
# is needed (containers/zap-active/ builds the active image in its active mode). `strip`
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
#
# The check step is a fixed script run by `python3 -B -c`, still in exec form:
# it runs `harden.py check baseline` as a child, shows what the child wrote,
# and fails the build unless the child exits 0 and prints its one positive
# line, naming the 11 add-ons the baseline keeps, each with its version, and
# that every dependency they declare is met. A harden.py that does nothing, or
# keeps one add-on fewer, cannot pass it. The step adds no file to the image.
FROM ghcr.io/zaproxy/zaproxy:2.17.1@sha256:fe2488fefce791fb4cb8588a19b0a3b055f50c66fb6fb729e0f91e3a2c9d88d8
USER root
COPY --chmod=0555 baseline.py harden.py /opt/knight/
RUN ["/usr/bin/python3", "-B", "/opt/knight/harden.py", "strip", "baseline"]
RUN ["/usr/bin/python3", "-B", "-c", "import re, subprocess, sys; ran = subprocess.run([sys.executable, '-B', '/opt/knight/harden.py', 'check', 'baseline'], capture_output=True, text=True, check=False); sys.stderr.write(ran.stdout + ran.stderr); said = [line for line in ran.stderr.splitlines() if re.fullmatch('harden: the baseline image keeps 11 add-ons: [A-Za-z]+ [0-9.]+(, [A-Za-z]+ [0-9.]+){10}; every add-on dependency they declare is met', line)]; sys.exit(0 if ran.returncode == 0 and len(said) == 1 else 'harden.py check baseline did not pass: the build needs exit 0 and the one line naming the 11 add-ons the baseline image keeps, and found exit ' + str(ran.returncode) + ' and ' + str(len(said)) + ' such lines')"]
USER 65534:65534
ENTRYPOINT ["/opt/knight/baseline.py"]
