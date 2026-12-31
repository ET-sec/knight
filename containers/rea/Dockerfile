# Knight's rea image: REA 7.2.0 (npm rea-agents) and the Ghidra it drives, for the reverse engineering lane. Upstream:
# https://github.com/morluto/rea (MIT) and https://github.com/NationalSecurityAgency/ghidra (Apache-2.0).
#
# Ghidra signs no release. npm attests REA's, but Knight has no Sigstore verifier to check that attestation. So the folder is
# held by its pins (config/supply/trust.yaml). Ghidra, Gradle, Gradle's signature and guava come by ADD --checksum lines, the same
# ones containers/ghidra/Dockerfile has. REA and every package it needs come by the one npm step below, which takes exactly
# what package-lock.json names, each by its SHA-512, and runs no script of any package. It is the one step with a network;
# supply holds it letter for letter. Every base is pinned by the digest of its multi-platform index.
#
# Knight starts its own driver (driver/driver.mjs), never REA: the driver hands REA one file and asks the questions of its own table. The
# in-image wrapper hands it that binary on standard input. Its stage is ghidra's but for its working folder: beside an npm
# step each file of our own folder lands under /opt/knight.
FROM golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS wrapper
WORKDIR /opt/knight/src
COPY wrapper/ ./
ENV CGO_ENABLED=0 GOFLAGS=-mod=readonly GOTOOLCHAIN=local GOPROXY=off
RUN --network=none ["go", "build", "-trimpath", "-ldflags=-s -w", "-o", "/out/knight-wrapper", "."]

# Ghidra as containers/ghidra/Dockerfile unpacks and builds it, word for word (tests/test_rea_folder.py holds the two files to
# each other; the reasons stand there).
FROM eclipse-temurin:25-jdk-noble@sha256:4b8048a40721206a8880e8cd3a6a699fb3d94be4afb5c8ff587bbd8b303149a1 AS unpack
ADD --checksum=sha256:2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67 https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip /tmp/ghidra_12.2_PUBLIC_20261016.zip
ADD --checksum=sha256:b2e9488498a2495d12f499d55c9a16fc48b1961ef051d384e13276e333de9f9b https://services.gradle.org/distributions/gradle-9.9.4-bin.zip /tmp/gradle-9.9.4-bin.zip
ADD --checksum=sha256:7a07590a1bf2663451b3d2b06423fc5e2a88fb292e736b820808767696d07c65 https://services.gradle.org/distributions/gradle-9.9.4-bin.zip.asc /tmp/gradle-9.9.4-bin.zip.asc
ADD --checksum=sha256:b530942257fb935f8b2cfaa5f8eb5bd59c555fd8e8d01b8ce98912e077ea606c https://repo1.maven.org/maven2/com/google/guava/guava/33.7.2-jre/guava-33.7.2-jre.jar /tmp/guava-33.7.2-jre.jar
COPY gradle-signing-key.asc /opt/knight/gradle-signing-key.asc
RUN --network=none ["/bin/sh", "-c", "set -e; sed -n '/^$/,/^=/p' /opt/knight/gradle-signing-key.asc | grep -v '^=' | base64 -d > /tmp/gradle-signing-key.gpg; gpgv --homedir /tmp --status-fd 1 --keyring /tmp/gradle-signing-key.gpg /tmp/gradle-9.9.4-bin.zip.asc /tmp/gradle-9.9.4-bin.zip > /tmp/gradle.status; if grep -Eq '^[[]GNUPG:[]] (BADARMOR|BADSIG|ERRSIG|EXPKEYSIG|EXPSIG|FAILURE|KEYEXPIRED|KEYREVOKED|NODATA|NO_PUBKEY|PLAINTEXT|REVKEYSIG|UNEXPECTED)( |$)' /tmp/gradle.status; then exit 1; fi; for word in NEWSIG GOODSIG VALIDSIG; do test $(grep -Ec \"^[[]GNUPG:[]] $word( |$)\" /tmp/gradle.status) = 1; done; grep -Fxq '[GNUPG:] VALIDSIG F3FF33E96F18AA62DD580F9651FBF517CE6D6B80 2026-12-10 1796910504 0 4 0 1 10 00 EA96F38569C044AAEF7FCF732887F479B0B9771A' /tmp/gradle.status"]
RUN --network=none ["/bin/sh", "-c", "set -e; mkdir /tmp/unpacked; cd /tmp/unpacked; jar xf /tmp/ghidra_12.2_PUBLIC_20261016.zip; jar xf /tmp/gradle-9.9.4-bin.zip; mv ghidra_12.2_PUBLIC /opt/ghidra; mv gradle-9.9.4 /opt/gradle; chmod -R u=rwX,go=rX /opt/ghidra /opt/gradle; chmod 0555 /opt/ghidra/support/analyzeHeadless /opt/ghidra/support/launch.sh /opt/gradle/bin/gradle; find /opt/ghidra -path '*/os/linux_x86_64/*' -type f -exec chmod 0555 {} +"]

# The two parts with published holes go out, as in ghidra's image.
RUN --network=none ["/bin/sh", "-c", "set -e; cd /opt/ghidra/Ghidra; rm -r Features/GhidraServer/data/yajsw-stable-13.18; rm Framework/Generic/lib/guava-32.1.3-jre.jar; install -m 0644 /tmp/guava-33.7.2-jre.jar Framework/Generic/lib/guava-33.7.2-jre.jar; test $(find /opt/ghidra -name 'guava-*.jar' | wc -l) = 1"]

FROM buildpack-deps:noble@sha256:a0d10ee2f90330d0edd3cd4031828cae6c68b40b1b735b015e99481dcf91a2bb AS natives
ARG TARGETARCH
COPY --from=unpack /opt/java/openjdk /opt/java/openjdk
COPY --from=unpack /opt/gradle /opt/gradle
COPY --from=unpack /opt/ghidra /opt/ghidra
ENV JAVA_HOME=/opt/java/openjdk GRADLE_USER_HOME=/tmp/gradle-home
RUN --network=none ["/bin/sh", "-c", "set -e; mkdir /out; case \"$TARGETARCH\" in amd64) test -x /opt/ghidra/Ghidra/Features/Decompiler/os/linux_x86_64/decompile;; arm64) cd /opt/ghidra/support/gradle; /opt/gradle/bin/gradle --offline --no-daemon buildNatives; cd /opt/ghidra; for built in Ghidra/Features/Decompiler:decompile Ghidra/Features/Decompiler:sleigh Ghidra/Features/FileFormats:lzfse GPL/DemanglerGnu:demangler_gnu_v2_24 GPL/DemanglerGnu:demangler_gnu_v2_41; do module=${built%:*}; name=${built#*:}; install -D -m 0555 \"$module/build/os/linux_arm_64/$name\" \"/out/$module/os/linux_arm_64/$name\"; done;; *) echo 'ghidra builds for linux/amd64 and linux/arm64 only' >&2; exit 1;; esac"]

# REA and its packages, and the Node they run on.
FROM node:24.24.0-bookworm-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202 AS packages
WORKDIR /opt/rea
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts --omit=dev --omit=optional --no-audit --no-fund
# REA's own archive brings copies of its packages inside it, and Node takes those before the ones above, which our lock holds one
# by one. So the copies go. The build stops when there are none, since a later REA may be packed otherwise. Any other package can bring
# copies in the same way, and npm says nothing of them: so each package that stands anywhere in the tree must be a place of
# package-lock.json, or the build stops and names it. The tests that come inside pino's archive hold made-up packages of that kind, so
# they go first, and the build stops when pino comes without them. If REA does not start this way it stays proposed: no copy comes back in.
RUN --network=none ["/bin/sh", "-c", "set -e; cd /opt/rea/node_modules/rea-agents; rm -r node_modules; cd /opt/rea; rm -r node_modules/pino/test; for held in $(find node_modules -name node_modules); do for one in $(find $held/ -mindepth 1 -maxdepth 1 ! -name .bin ! -name .package-lock.json); do case ${one##*/} in @*) one=$(find $one/ -mindepth 1 -maxdepth 1);; esac; for each in $one; do grep -Fq \"\\\"$each\\\": {\" package-lock.json || { echo \"$each stands in no place of package-lock.json\" >&2; exit 1; }; done; done; done"]

# The image Knight runs. Of the Node base only the one program node comes along: no npm and nothing else that could fetch or
# install. REA reads where Ghidra is from GHIDRA_INSTALL_DIR; the driver hands it that, the heap and Java's place, and no
# other setting of this image but the path and the language.
FROM eclipse-temurin:25-jdk-noble@sha256:4b8048a40721206a8880e8cd3a6a699fb3d94be4afb5c8ff587bbd8b303149a1
ENV HOME=/tmp JAVA_TOOL_OPTIONS=-Duser.home=/tmp GHIDRA_HEADLESS_MAXMEM=2G GHIDRA_INSTALL_DIR=/opt/ghidra
# login and passwd go, as in ghidra's image.
RUN --network=none ["dpkg", "--purge", "--force-depends", "--force-remove-essential", "login", "passwd"]
COPY --from=unpack /opt/ghidra /opt/ghidra
COPY --from=natives /out/ /opt/ghidra/
COPY --from=packages /usr/local/bin/node /usr/local/bin/node
COPY --from=packages /opt/rea /opt/rea
COPY --chmod=0555 driver/driver.mjs /opt/knight/driver/driver.mjs
COPY --chmod=0444 driver/questions.mjs /opt/knight/driver/questions.mjs
COPY --from=wrapper --chmod=0555 /out/knight-wrapper /usr/local/bin/knight-wrapper
USER 65534:65534
ENTRYPOINT ["/opt/knight/driver/driver.mjs"]
