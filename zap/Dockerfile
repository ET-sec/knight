# Knight's ZAP baseline image: ZAP's own image with a small wrapper
# (baseline.py) that runs the spider and the passive scanner, never the
# active scanner, and prints ZAP's JSON report on stdout.
# Upstream: https://github.com/zaproxy/zaproxy (Apache-2.0). Base pinned by
# the digest of its multi-platform index (linux/amd64 and linux/arm64), so
# the same line builds on an Apple Silicon Mac and on an x86 CI runner.
# Knight builds this locally and tags it by the hash of this folder.
#
# After the copy the build removes what a baseline scan never needs and an
# attacker would want: every shell, pip, curl, wget and netcat, the bundled
# Firefox and the Webswing desktop, and the add-ons that attack or reach out
# (active scan rules, fuzzer, brute force, out-of-band callbacks, the AJAX
# spider and its browser drivers, external program and script runners, and
# the heads-up display). Nothing in the image can then run an active scan,
# even if its API were asked to. The call home add-on stays because ZAP
# refuses to start without it; `-silent` turns it off and the egress guard
# drops anything it would send.
FROM ghcr.io/zaproxy/zaproxy:2.17.0@sha256:7aaa659b0d43078febd82e29bad112285c370727e86ab8340444220e17d9f0d2
USER root
COPY --chmod=0555 baseline.py /opt/knight/baseline.py
RUN cd /zap/plugin \
    && rm -f ascanrules*.zap fuzz-*.zap bruteforce-*.zap oast-*.zap domxss-*.zap spiderAjax-*.zap selenium-*.zap \
       client-*.zap hud-*.zap invoke-*.zap scripts-*.zap graaljs-*.zap sequence-*.zap zest-*.zap webdriver*.zap \
    && rm -rf /usr/lib/firefox-esr /zap/webswing /zap/zap-webswing.sh /zap/zap-x.sh \
    && rm -rf /usr/local/lib/python3.11/dist-packages/pip /usr/local/lib/python3.11/dist-packages/pip-*.dist-info /usr/lib/python3/dist-packages/pip /usr/lib/python3/dist-packages/pip-*.dist-info /usr/local/bin/pip* /usr/bin/pip* \
    && rm -f /usr/bin/curl /usr/bin/wget /usr/bin/nc /usr/bin/nc.openbsd /usr/bin/netcat \
    && rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash /bin/rbash
USER 65534:65534
ENTRYPOINT ["/opt/knight/baseline.py"]
