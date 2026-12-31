# Metasploit Framework for the infra lane, built by Knight, check only. Upstream:
# https://github.com/rapid7/metasploit-framework (BSD-3-Clause). The base is Metasploit's own image, which holds the
# framework, its Ruby and its gems; Knight adds its driver (driver.rb), the driver's self-test (selftest.rb), the
# module allowlist (allowlist.yaml) and the SHA-256 of the module and msfrpcd's RPC files at the upstream release tag
# (upstream.sha256), and fetches nothing.
#
# The driver reads one JSON request on stdin, starts msfrpcd bound to 127.0.0.1 inside this container with a random
# user and password for the one call, sends exactly one module.check and prints one JSON line. Every RPC goes through
# one function whose method must be on a closed list, so module.execute cannot be sent; msfrpcd's port is never
# published, and no port is exposed.
#
# Docker Hub signs nothing Knight checks (config/supply/trust.yaml, kind registry_digest), so the folder is held by its
# pins alone: the base is pinned by digest, version 6.5.14, published 2026-12-03, and no step fetches anything
# (supply.pin_problems). Every RUN step runs with --network=none. The second source is the upstream tag: the self-test
# holds the image's module and RPC files to their hashes at the tag, so a doctored image fails its build.
#
# linux/amd64 only: Docker Hub publishes this image for linux/amd64 alone (every tag read 2026-12-22), so the digest
# below is a single-platform manifest and a build on any other architecture stops at the first step with one line.
FROM metasploitframework/metasploit-framework:6.5.14@sha256:bec4e92cb203ae8a99883b424aaa063cd566b25a791be8bbe53facdc91995bda
# The base gives ruby and nmap cap_net_raw and cap_net_bind_service as file capabilities. A Knight container drops
# every capability, and the kernel refuses to exec a file whose capabilities it cannot grant, so both lose theirs.
RUN --network=none ["/bin/sh", "-c", "test \"$(uname -m)\" = x86_64 || { echo 'metasploit builds for linux/amd64 only' >&2; exit 1; }; /usr/sbin/setcap -r \"$(command -v ruby)\" && /usr/sbin/setcap -r \"$(command -v nmap)\""]
# Fixed modes whatever the builder's umask: the interpreter reads the two scripts, so nothing here is executable.
COPY --chmod=0444 driver.rb selftest.rb allowlist.yaml upstream.sha256 /opt/knight/
USER 65534:65534
# The build-time self-test, as the image's own user with no network: it sends module.execute and an unlisted method
# through the driver's one RPC function and holds each refused before a connection, against a loopback listener that a
# listed method does reach; it holds the request shapes, the allowlist, the image's files against the tag's hashes,
# and drives the whole call path against a fake msfrpcd that a forked child plays on loopback.
RUN --network=none ["/usr/local/bin/ruby", "/opt/knight/selftest.rb"]
ENTRYPOINT ["/usr/local/bin/ruby", "/opt/knight/driver.rb"]
