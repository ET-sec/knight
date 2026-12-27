# nmap for the scout lane, built by Knight from nmap's own signed source.
# The instrumentisto image Knight used before stopped at 7.98 in January and
# sits on Alpine packages that have since been fixed. Upstream:
# https://nmap.org (NPSL-0.95).
#
# tool.lock names the source tarball by SHA-256. Knight fetches it from
# nmap.org on the host and keeps it only once its .asc signature verifies with
# gpgv against the Nmap Project Signing Key pinned in config/supply/trust.yaml
# and its SHA-256 matches the lock (src/knight/supply.py fetch); the build
# copies that verified file and fetches nothing itself. 7.993 came out on
# 2026-10-23 and was checked by hand on 2026-11-01, after the 7-day cooldown
# every other pin follows.
#
# Only nmap itself is built (no Zenmap, Ndiff, Nping or Ncat). The bundled Lua
# is compiled in; the NSE library and the version probes ship because -sV
# reads them. Base pinned by the digest of its multi-platform index (arm64 and
# amd64). Alpine packages are pinned by version; Alpine keeps only the newest
# build of each package in a release branch, so when a fix lands the old
# version disappears, this build fails loudly, and the pin is raised by hand
# (docs/tools/scout.md, "Built images and their pins").
FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS build
RUN apk add --no-cache build-base=0.5-r4 linux-headers=7.0.0-r1 libpcap-dev=1.10.7-r0 \
      openssl-dev=3.5.10-r0 libssh2-dev=1.11.1-r4 zlib-dev=1.4-r0
COPY artifacts/nmap-7.993.tar.bz2 /src/nmap.tar.bz2
WORKDIR /src
# The --top-ports and --port-ratio checks in 7.992 and 7.993 read errno after
# strtol and strtod without clearing it first, so a value left over from an
# earlier libc call fails every valid number ("--top-ports should be an
# integer between 1 and 65535"). It happens on Alpine's musl; 7.991 did not
# check errno. The two lines below clear errno before each call. The build
# fails if the source already clears errno anywhere (upstream fixed it) or if
# either line stops matching, so the patch is dropped once a release fixes it.
RUN tar -xjf nmap.tar.bz2 && cd nmap-7.993 \
 && ! grep -q 'errno = 0' nmap.cc \
 && sed -i -e 's/l = strtol(optarg, &ptr, 10);/errno = 0; l = strtol(optarg, \&ptr, 10);/' \
           -e 's/d = strtod(optarg, &ptr);/errno = 0; d = strtod(optarg, \&ptr);/' nmap.cc \
 && test "$(grep -c 'errno = 0; [ld] = strto' nmap.cc)" -eq 2 \
 && ./configure --prefix=/usr --without-zenmap --without-ndiff --without-nping --without-ncat \
      --with-liblua=included --with-libpcap --with-openssl --with-libssh2 --with-libz \
 && make -j"$(nproc)" \
 && make install DESTDIR=/out \
 && strip /out/usr/bin/nmap
# -sV runs every script in nmap's version category against the open ports it
# finds, and the profiles forbid --script, -sC and -A, so that category is all
# the scripting a call reaches. Two 7.993 version scripts are in a riskier
# category as well: iec61850-mms (intrusive; it queries an industrial control
# server on TCP 102) and wdb-version (vuln; the VxWorks debug service on UDP
# 17185, which no profile's -sV reaches). Both are removed with their
# script.db lines. The build then fails if any script.db entry in the version
# category is also intrusive, vuln, dos, exploit or brute and is not named in
# `allowed`, which is empty; so a release that adds one, or moves one into the
# version category, is read before it ships. It fails too if either script is
# missing (renamed or dropped upstream: read the release again) or if
# script.db stops holding one entry per line, so the check never passes on a
# file it cannot read.
WORKDIR /out/usr/share/nmap/scripts
RUN allowed='' \
 && rm iec61850-mms.nse wdb-version.nse \
 && test "$(grep -cE '^Entry \{ filename = "(iec61850-mms|wdb-version)\.nse", ' script.db)" -eq 2 \
 && grep -vE '^Entry \{ filename = "(iec61850-mms|wdb-version)\.nse", ' script.db > script.db.new \
 && mv script.db.new script.db \
 && ! grep -vE '^Entry \{ filename = "[a-z0-9_.-]+\.nse", categories = \{ ("[a-z]+", )+\} \}$' script.db \
 && grep -qF '"version"' script.db \
 && risky="$(grep -F '"version"' script.db | grep -E '"(intrusive|vuln|dos|exploit|brute)"' | sed -E 's/^Entry \{ filename = "([^"]+)".*/\1/')" \
 && for f in $risky; do case " $allowed " in *" $f "*) ;; *) echo "nmap/Dockerfile: $f is a version script that is also intrusive, vuln, dos, exploit or brute; read it, then remove it or name it in allowed" >&2; exit 1 ;; esac; done

# The in-image wrapper (wrapper/), which Knight starts as the first process
# of a call whose profile declares output (src/knight/container.py). The
# entrypoint stays the tool, so the lab name lookup and every other call run
# it directly. Knight stages wrapper/ into this build context
# (src/knight/images.py, stage_wrapper) and its folder hash covers it. One
# static binary from the standard library alone, built with the Go builder
# containers/naabu/Dockerfile pins, the same digest, so Dependabot moves one pin.
FROM golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS wrapper
WORKDIR /src
COPY wrapper/ ./
ENV CGO_ENABLED=0 GOFLAGS=-mod=readonly GOTOOLCHAIN=local GOPROXY=off
RUN ["go", "build", "-trimpath", "-ldflags=-s -w", "-o", "/out/knight-wrapper", "."]

FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
RUN ["apk", "add", "--no-cache", "--upgrade", "libpcap=1.10.7-r0", "libssh2=1.11.1-r4", \
     "libcrypto3=3.5.10-r0", "libssl3=3.5.10-r0", "zlib=1.4-r0", "libstdc++=15.2.0-r5", "libgcc=15.2.0-r5"]
COPY --from=build /out/usr/bin/nmap /usr/bin/nmap
COPY --from=build /out/usr/share/nmap /usr/share/nmap
COPY --from=wrapper --chmod=0555 /out/knight-wrapper /usr/local/bin/knight-wrapper
# No shell and no package manager at run time: Knight starts the binary
# directly, so busybox (/bin/sh), apk and its helpers are removed last.
# alpine-baselayout depends on busybox, so it goes too, and apk then purges
# what only they needed: alpine-baselayout-data (/etc/passwd, /etc/services,
# /etc/protocols, /tmp) and the CA bundle. Neither tool reads them (scans
# match the unstripped image, uid 65534 needs no passwd entry, Knight mounts
# /tmp). apk's database is kept, so a scanner still sees every package left.
RUN ["apk", "del", "--purge", "--no-cache", "apk-tools", "libapk", "ssl_client", "scanelf", "musl-utils", "busybox", "busybox-binsh", "alpine-baselayout"]
USER 65534:65534
ENTRYPOINT ["/usr/bin/nmap"]
