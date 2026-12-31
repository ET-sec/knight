# Zeek for the capture lane's parse call: Zeek's own image cut down to Zeek
# alone, with Knight's script that prints the rows zeek_v1 reads and Knight's
# in-image wrapper. Upstream: https://zeek.org (BSD-3-Clause).
#
# Zeek signs its source archive and no image: on 2026-12-22 no signature,
# attestation or package list stood beside this one. tool.lock names it by the
# digest of its multi-platform index (amd64 and arm64), as containers/zap/tool.lock names
# ZAP's. Docker pulls the base by that digest; the build fetches nothing else
# of Zeek's. Its trust row pins no identity, so knight tools install takes this
# digest and no other (supply.ORDERED).
#
# harden.py runs once, in exec form, with the image's own python3. It installs four
# newer Debian packages and has dpkg take out five, whose own scripts still have the
# image's shell. Then it takes out python3, perl, git, jq, net-tools, procps, the shells,
# and every program in Zeek's bin folder but zeek, then fails the build if any
# is left; python3 goes last of all. The step after it runs zeek with
# --parse-only on knight_rows.zeek, with no shell either: the build fails when
# zeek no longer starts, or when an option the script sets, the password
# capture ones and the tunnel analyzers among them, is not one Zeek 9.0.2 has.

# The in-image wrapper (wrapper/), which Knight starts as the first process
# of a call whose profile declares output (src/knight/container.py), as
# containers/tshark/Dockerfile builds it. Knight stages wrapper/ into this build context
# (src/knight/images.py, stage_wrapper) and its folder hash covers it. One
# static binary from the standard library alone, built with the Go builder
# containers/naabu/Dockerfile pins, the same digest, so Dependabot moves one pin.
FROM golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS wrapper
WORKDIR /src
COPY wrapper/ ./
ENV CGO_ENABLED=0 GOFLAGS=-mod=readonly GOTOOLCHAIN=local GOPROXY=off
RUN --network=none ["go", "build", "-trimpath", "-ldflags=-s -w", "-o", "/out/knight-wrapper", "."]

FROM zeek/zeek:9.0.2@sha256:3e411089767bdcb3c5e6c07c1326d8bbad95a7a5515c7fc345ca48373ca66366
USER root
# Four Debian packages past the base's own, each with a High hole Debian has mended since the image was made. They come from
# Debian's snapshot archive, which keeps a file for good; the mirrors drop one at the next update. Docker checks each file
# against its hash before a byte of it enters the image, tool.lock names the same hashes, and harden.py installs those of the
# architecture it runs on. No RUN step has the network, so nothing else can be fetched.
ADD --checksum=sha256:d31c57efd9f75dbc86732f016ef7fb244edd9d0908186aaeddc7b6fb9109ff99 https://snapshot.debian.org/archive/debian-security/20261231T000000Z/pool/updates/main/d/dbus/libdbus-1-3_1.16.6-0+deb13u1_amd64.deb /opt/knight/debs/libdbus-1-3_1.16.6-0+deb13u1_amd64.deb
ADD --checksum=sha256:dd40c7d860e114b554160c0c2834b91dd2d8f01d0ed20c7c429621aee15dd3b0 https://snapshot.debian.org/archive/debian-security/20261231T000000Z/pool/updates/main/g/glibc/libc-bin_2.41-12+deb13u6_amd64.deb /opt/knight/debs/libc-bin_2.41-12+deb13u6_amd64.deb
ADD --checksum=sha256:e9bb3497fa0def62266ef6300d07ce830ef52d52922352723417d3719ef87f0e https://snapshot.debian.org/archive/debian-security/20261231T000000Z/pool/updates/main/g/glibc/libc6_2.41-12+deb13u6_amd64.deb /opt/knight/debs/libc6_2.41-12+deb13u6_amd64.deb
ADD --checksum=sha256:0637cf06d62cb22ef7b285b2e9b43a2ad6c27efcd6cc477e4b17115ded573031 https://snapshot.debian.org/archive/debian-security/20261231T000000Z/pool/updates/main/o/openssl/libssl3t64_3.5.10-1~deb13u1_amd64.deb /opt/knight/debs/libssl3t64_3.5.10-1~deb13u1_amd64.deb
ADD --checksum=sha256:7d13d05db22254e52543a80774e1218ac0acb1a8cb95a492090467d60263c489 https://snapshot.debian.org/archive/debian-security/20261231T000000Z/pool/updates/main/d/dbus/libdbus-1-3_1.16.6-0+deb13u1_arm64.deb /opt/knight/debs/libdbus-1-3_1.16.6-0+deb13u1_arm64.deb
ADD --checksum=sha256:4974b72a1dbe563e3331c9072a670707773bd4c416cb06d3aad7c1962703e468 https://snapshot.debian.org/archive/debian-security/20261231T000000Z/pool/updates/main/g/glibc/libc-bin_2.41-12+deb13u6_arm64.deb /opt/knight/debs/libc-bin_2.41-12+deb13u6_arm64.deb
ADD --checksum=sha256:ebcfd639bfc151e63d4826ea573aebc2a1cda2e0558b544fe712ea0fbd58ac30 https://snapshot.debian.org/archive/debian-security/20261231T000000Z/pool/updates/main/g/glibc/libc6_2.41-12+deb13u6_arm64.deb /opt/knight/debs/libc6_2.41-12+deb13u6_arm64.deb
ADD --checksum=sha256:4b4eaf64e5c5eccbbd561f30620f4e37e66b32de0cde5f90c7c44f5c2a42fc56 https://snapshot.debian.org/archive/debian-security/20261231T000000Z/pool/updates/main/o/openssl/libssl3t64_3.5.10-1~deb13u1_arm64.deb /opt/knight/debs/libssl3t64_3.5.10-1~deb13u1_arm64.deb
COPY --chmod=0555 knight_rows.zeek harden.py /opt/knight/
RUN --network=none ["/usr/bin/python3", "-I", "-B", "/opt/knight/harden.py"]
RUN --network=none ["/usr/local/zeek/bin/zeek", "--parse-only", "/opt/knight/knight_rows.zeek"]
COPY --from=wrapper --chmod=0555 /out/knight-wrapper /usr/local/bin/knight-wrapper
USER 65534:65534
ENTRYPOINT ["/usr/local/zeek/bin/zeek"]
