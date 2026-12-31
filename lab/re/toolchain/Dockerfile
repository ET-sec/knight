# The lab/re toolchain: gcc, binutils, the cross pair for the other Linux target and MinGW-w64,
# every package pinned to its version in one Debian snapshot, so lab/re/build.sh builds the same bytes every time.
# lab/re/build.sh runs it with no network; it only runs make over the sources mounted at /src.
FROM debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

ARG SNAPSHOT=snapshot.debian.org/archive/debian/20261201T000000Z

# apt checks the snapshot's signed InRelease with the base's own debian-archive-keyring on both steps below, over
# http as over https. The base has no CA bundle, so the first step fetches only ca-certificates and openssl over http.
RUN printf 'Types: deb\nURIs: http://%s/\nSuites: trixie\nComponents: main\nSigned-By: /usr/share/keyrings/debian-archive-keyring.gpg\n' "$SNAPSHOT" \
        > /etc/apt/sources.list.d/debian.sources \
    && printf 'Acquire::Check-Valid-Until "false";\n' > /etc/apt/apt.conf.d/10snapshot \
    && apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates=20250419+deb13u1 openssl=3.5.9-1~deb13u1 \
    && sed -i 's|^URIs: http://|URIs: https://|' /etc/apt/sources.list.d/debian.sources \
    && rm -rf /var/lib/apt/lists/*

# lab/re builds on arm64 alone (lab/re/build.sh passes --platform linux/arm64), the one kind of machine the six hashes
# were shown on, so the cross pair is the x86-64 one.
RUN [ "$(dpkg --print-architecture)" = arm64 ] || { echo "lab/re toolchain: arm64 alone, not $(dpkg --print-architecture)" >&2; exit 1; } \
    && apt-get update \
    && apt-get install -y gcc=4:14.2.0-1 make=4.4.1-2 binutils=2.44-3 \
        gcc-mingw-w64-x86-64-win32=14.2.0-19+27+b1 gcc-x86-64-linux-gnu=4:14.2.0-1 binutils-x86-64-linux-gnu=2.44-3 \
    && rm -rf /var/lib/apt/lists/*

USER 65534:65534
WORKDIR /src
CMD ["make"]
