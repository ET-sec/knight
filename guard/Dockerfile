# The egress guard. Each tool call runs inside this container's network
# namespace; the guard's firewall lets traffic reach only the address the gate
# approved. The tool has no NET_ADMIN, so it cannot change the rules.
# Base pinned by digest; knight builds this locally and tags it by a hash
# over every file in this folder (src/knight/images.py).
FROM alpine:3.22.6@sha256:5291449c3df73caf6ed85e649dec1b9e818b39a5d8c871e97afc13e9cd5e8fa8
RUN apk add --no-cache iptables ip6tables
COPY guard.sh /usr/local/bin/guard.sh
ENTRYPOINT ["/bin/sh", "/usr/local/bin/guard.sh"]
