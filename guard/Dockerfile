# The egress guard. Each tool call runs inside this container's network
# namespace; the guard's firewall lets traffic reach only the address the gate
# approved. The tool has no NET_ADMIN, so it cannot change the rules.
# Base pinned by digest; knight builds this locally and tags it by a hash
# over every file in this folder (src/knight/images.py).
# Alpine packages are pinned by version; Alpine keeps only the newest build of
# each package in a release branch, so when a fix lands the old version
# disappears, this build fails loudly, and the pin is raised by hand
# (docs/tools/scout.md, "Built images and their pins").
FROM alpine:3.24.2@sha256:294b683cb724975bec92580e1e685676bd4b50bda910ddb8c51d4cabeaec77e6
RUN apk add --no-cache --upgrade iptables=1.8.13-r0 \
      libcrypto3=3.5.9-r0 libssl3=3.5.9-r0 zlib=1.3.2-r1
COPY guard.sh /usr/local/bin/guard.sh
ENTRYPOINT ["/bin/sh", "/usr/local/bin/guard.sh"]
