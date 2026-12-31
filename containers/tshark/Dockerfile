# dumpcap for the capture lane, built by Knight from Wireshark's own signed
# source, and nothing else of Wireshark: no tshark, no dissector, no file
# reader beyond what dumpcap needs to write a capture. Upstream:
# https://www.wireshark.org (GPL-2.0-or-later).
#
# tool.lock names the source tarball by SHA-256. Wireshark signs no file, but
# one list of each release's file hashes. Knight fetches that list and the
# tarball from www.wireshark.org on the host and keeps the tarball only once
# the list verifies with gpgv against the release key pinned in
# config/supply/trust.yaml and names the lock's SHA-256
# (src/knight/supply.py verify_openpgp_list); the build copies that verified
# file and fetches nothing of Wireshark's itself. 5.0.1 came out on
# 2026-12-16.
#
# Base pinned by the digest of its multi-platform index (arm64 and amd64).
# Alpine packages are pinned by version; Alpine keeps only the newest build of
# each package in a release branch, so when a fix lands the old version
# disappears, this build fails loudly, and the pin is raised by hand
# (docs/tools/scout.md, "Built images and their pins").
FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS build
RUN apk add --no-cache build-base=0.5-r4 cmake=4.2.3-r0 python3=3.14.11-r0 perl=5.42.3-r0 flex=2.6.4-r8 linux-headers=7.0.0-r1 \
      glib-dev=2.88.4-r1 libpcap-dev=1.10.7-r0 libcap-dev=2.78-r0 libgcrypt-dev=1.12.2-r0 pcre2-dev=10.49-r0 \
      c-ares-dev=1.34.9-r0 libxml2-dev=2.13.9-r5
COPY artifacts/wireshark-5.0.1.tar.xz /src/wireshark.tar.xz
WORKDIR /src
# c-ares, libxml2 and flex are asked for by the configure step alone; dumpcap
# links none of them. Every optional library is off by name, so what is
# installed decides nothing. ENABLE_CAP is on: dumpcap then drops every
# capability it holds once the interface is open, before it reads a packet
# (dumpcap.c capture_loop_open_input, relinquish_all_capabilities). The build
# fails if configure did not find libcap or libpcap.
RUN tar -xJf wireshark.tar.xz && cmake -S wireshark-5.0.1 -B build -DCMAKE_BUILD_TYPE=Release \
      -DBUILD_wireshark=OFF -DBUILD_tshark=OFF -DBUILD_rawshark=OFF -DBUILD_text2pcap=OFF -DBUILD_mergecap=OFF \
      -DBUILD_reordercap=OFF -DBUILD_editcap=OFF -DBUILD_capinfos=OFF -DBUILD_captype=OFF -DBUILD_randpkt=OFF \
      -DBUILD_dftest=OFF -DBUILD_sharkd=OFF -DBUILD_mmdbresolve=OFF -DBUILD_dcerpcidl2wrs=OFF \
      -DBUILD_androiddump=OFF -DBUILD_sshdump=OFF -DBUILD_ciscodump=OFF -DBUILD_dpauxmon=OFF \
      -DBUILD_randpktdump=OFF -DBUILD_wifidump=OFF -DBUILD_sdjournal=OFF -DBUILD_udpdump=OFF \
      -DENABLE_PLUGINS=OFF -DENABLE_PCAP=ON -DENABLE_CAP=ON -DENABLE_NETLINK=OFF -DENABLE_ZLIB=OFF -DENABLE_ZLIBNG=OFF \
      -DENABLE_ZSTD=OFF -DENABLE_LZ4=OFF -DENABLE_XXHASH=OFF -DENABLE_GNUTLS=OFF -DENABLE_CPUINFO=OFF -DENABLE_LUA=OFF \
 && grep -q '^#define HAVE_LIBPCAP 1$' build/config.h \
 && grep -q '^#define HAVE_LIBCAP 1$' build/config.h \
 && cmake --build build --target dumpcap -j "$(nproc)" \
 && install -D -m 0555 build/run/dumpcap /out/usr/bin/dumpcap \
 && strip /out/usr/bin/dumpcap

# The in-image wrapper (wrapper/), which Knight starts as the first process
# of a call whose profile declares output (src/knight/container.py), as
# containers/nmap/Dockerfile builds it. Knight stages wrapper/ into this build context
# (src/knight/images.py, stage_wrapper) and its folder hash covers it. One
# static binary from the standard library alone, built with the Go builder
# containers/naabu/Dockerfile pins, the same digest, so Dependabot moves one pin.
FROM golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS wrapper
WORKDIR /src
COPY wrapper/ ./
ENV CGO_ENABLED=0 GOFLAGS=-mod=readonly GOTOOLCHAIN=local GOPROXY=off
RUN ["go", "build", "-trimpath", "-ldflags=-s -w", "-o", "/out/knight-wrapper", "."]

FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
RUN ["apk", "add", "--no-cache", "--upgrade", "libpcap=1.10.7-r0", "libcap2=2.78-r0", "glib=2.88.4-r1", "libgcrypt=1.12.2-r0", \
     "libgpg-error=1.61-r0", "pcre2=10.49-r0", "zlib=1.4-r0", "libffi=3.8.3-r0", "libintl=1.0-r0", "libmount=2.42.3-r1", \
     "libblkid=2.42.3-r1", "libeconf=0.8.3-r0", \
     "busybox=1.37.0-r35", "busybox-binsh=1.37.0-r35", "ssl_client=1.37.0-r35"]
COPY --from=build /out/usr/bin/dumpcap /usr/bin/dumpcap
COPY --from=wrapper --chmod=0555 /out/knight-wrapper /usr/local/bin/knight-wrapper
RUN ["apk", "del", "--purge", "--no-cache", "apk-tools", "libapk", "ssl_client", "scanelf", "musl-utils"]
# No shell at run time: Knight starts the binary directly. Alpine's glib
# package depends on /bin/sh for its own tools, so apk will not take busybox
# out; every link busybox made and then busybox itself are removed here
# instead, and apk's database, which a scanner reads, still lists it. glib's
# command line tools go too, since dumpcap runs none.
RUN ["/bin/busybox", "sh", "-c", "set -eu; /bin/busybox rm -f /usr/bin/gio* /usr/bin/gdbus* /usr/bin/gapplication /usr/bin/gsettings /usr/bin/glib-* /usr/bin/gi-*; for f in $(/bin/busybox --list-full); do if [ -L \"/$f\" ]; then /bin/busybox rm -f \"/$f\"; fi; done; /bin/busybox rm -f \"$(/bin/busybox readlink -f /bin/busybox)\""]
USER 65534:65534
ENTRYPOINT ["/usr/bin/dumpcap"]
