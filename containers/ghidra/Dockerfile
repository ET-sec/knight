# Knight's ghidra image: Ghidra 12.2 run headless, from the zip its GitHub release publishes, for the reverse
# engineering lane. Upstream:
# https://github.com/NationalSecurityAgency/ghidra (Apache-2.0).
#
# Ghidra signs no release, so the folder is held by its pins (config/supply/trust.yaml): both zips and Gradle's
# signature and one library are fetched by ADD --checksum lines whose address and SHA-256 are the artifacts of tool.lock, which the Docker build checks before a byte enters the image and supply.pin_problems holds
# to the lock (_checked_adds); every RUN step runs with --network=none, so no step can fetch whatever its command
# names (_sealed_runs); every base is pinned by the digest of its multi-platform index. Nothing is fetched at run time.
#
# The in-image wrapper (wrapper/) hands a call its binary on standard input, which the export entry, export/entry.sh,
# reads: Knight starts it as the first process of a call whose profile declares output (src/knight/container.py). The
# entrypoint stays the tool. Knight stages wrapper/ into this build context (src/knight/images.py, stage_wrapper) and
# its folder hash covers it. The Go builder is the one containers/naabu/Dockerfile pins, the same digest.
FROM golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS wrapper
WORKDIR /src
COPY wrapper/ ./
ENV CGO_ENABLED=0 GOFLAGS=-mod=readonly GOTOOLCHAIN=local GOPROXY=off
RUN --network=none ["go", "build", "-trimpath", "-ldflags=-s -w", "-o", "/out/knight-wrapper", "."]

# Both zips, unpacked with the Java Development Kit's own jar, since the base carries no unzip. jar keeps no execute
# bit, so the modes are set by hand: every file read only for the tool's user, and the launch scripts, Gradle's and the
# x86-64 natives the release ships made executable.
#
# Gradle signs its zip, so before anything opens it gpgv, which the base carries, checks the signature against
# gradle-signing-key.asc, the block of Gradle's current key at https://gradle.org/keys/, fingerprint
# EA96F38569C044AAEF7FCF732887F479B0B9771A, and nothing else. The step passes as supply.verify_openpgp does: a zero
# exit, none of the statuses of supply.REFUSING_STATUS (a bad, expired or revoked signature or key among them), and one
# good, valid signature, whose primary key is that one.
FROM eclipse-temurin:25-jdk-noble@sha256:4b8048a40721206a8880e8cd3a6a699fb3d94be4afb5c8ff587bbd8b303149a1 AS unpack
ADD --checksum=sha256:2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67 https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip /tmp/ghidra_12.2_PUBLIC_20261016.zip
ADD --checksum=sha256:b2e9488498a2495d12f499d55c9a16fc48b1961ef051d384e13276e333de9f9b https://services.gradle.org/distributions/gradle-9.9.4-bin.zip /tmp/gradle-9.9.4-bin.zip
ADD --checksum=sha256:7a07590a1bf2663451b3d2b06423fc5e2a88fb292e736b820808767696d07c65 https://services.gradle.org/distributions/gradle-9.9.4-bin.zip.asc /tmp/gradle-9.9.4-bin.zip.asc
ADD --checksum=sha256:b530942257fb935f8b2cfaa5f8eb5bd59c555fd8e8d01b8ce98912e077ea606c https://repo1.maven.org/maven2/com/google/guava/guava/33.7.2-jre/guava-33.7.2-jre.jar /tmp/guava-33.7.2-jre.jar
COPY gradle-signing-key.asc /opt/knight/gradle-signing-key.asc
RUN --network=none ["/bin/sh", "-c", "set -e; sed -n '/^$/,/^=/p' /opt/knight/gradle-signing-key.asc | grep -v '^=' | base64 -d > /tmp/gradle-signing-key.gpg; gpgv --homedir /tmp --status-fd 1 --keyring /tmp/gradle-signing-key.gpg /tmp/gradle-9.9.4-bin.zip.asc /tmp/gradle-9.9.4-bin.zip > /tmp/gradle.status; if grep -Eq '^[[]GNUPG:[]] (BADARMOR|BADSIG|ERRSIG|EXPKEYSIG|EXPSIG|FAILURE|KEYEXPIRED|KEYREVOKED|NODATA|NO_PUBKEY|PLAINTEXT|REVKEYSIG|UNEXPECTED)( |$)' /tmp/gradle.status; then exit 1; fi; for word in NEWSIG GOODSIG VALIDSIG; do test $(grep -Ec \"^[[]GNUPG:[]] $word( |$)\" /tmp/gradle.status) = 1; done; grep -Fxq '[GNUPG:] VALIDSIG F3FF33E96F18AA62DD580F9651FBF517CE6D6B80 2026-12-10 1796910504 0 4 0 1 10 00 EA96F38569C044AAEF7FCF732887F479B0B9771A' /tmp/gradle.status"]
RUN --network=none ["/bin/sh", "-c", "set -e; mkdir /tmp/unpacked; cd /tmp/unpacked; jar xf /tmp/ghidra_12.2_PUBLIC_20261016.zip; jar xf /tmp/gradle-9.9.4-bin.zip; mv ghidra_12.2_PUBLIC /opt/ghidra; mv gradle-9.9.4 /opt/gradle; chmod -R u=rwX,go=rX /opt/ghidra /opt/gradle; chmod 0555 /opt/ghidra/support/analyzeHeadless /opt/ghidra/support/launch.sh /opt/gradle/bin/gradle; find /opt/ghidra -path '*/os/linux_x86_64/*' -type f -exec chmod 0555 {} +"]

# Two parts of the release have published holes that Ghidra's newest release does not mend yet. The service wrapper of Ghidra's server (yajsw)
# goes, since no call starts a server. guava 32.1.3, a library Ghidra needs, gives way to 33.7.2, the release its makers mended the hole in,
# under its own name. No file of upstream's is edited, so four of the release's lists still name the old ones; the README names them. The step
# stops when either is not where it was or when a second guava lies anywhere, as it will when a later Ghidra brings another: then it goes out.
RUN --network=none ["/bin/sh", "-c", "set -e; cd /opt/ghidra/Ghidra; rm -r Features/GhidraServer/data/yajsw-stable-13.18; rm Framework/Generic/lib/guava-32.1.3-jre.jar; install -m 0644 /tmp/guava-33.7.2-jre.jar Framework/Generic/lib/guava-33.7.2-jre.jar; test $(find /opt/ghidra -name 'guava-*.jar' | wc -l) = 1"]

# Ghidra's release ships native programs for Linux on x86-64 and none for Linux on arm64, so an arm64 build makes them
# here from the C and C++ sources in the zip, with Gradle offline, and an amd64 build only checks the shipped decompiler
# is there. The compiler comes with the base, so nothing is installed. Nothing of this stage but /out reaches the image.
FROM buildpack-deps:noble@sha256:a0d10ee2f90330d0edd3cd4031828cae6c68b40b1b735b015e99481dcf91a2bb AS natives
ARG TARGETARCH
COPY --from=unpack /opt/java/openjdk /opt/java/openjdk
COPY --from=unpack /opt/gradle /opt/gradle
COPY --from=unpack /opt/ghidra /opt/ghidra
ENV JAVA_HOME=/opt/java/openjdk GRADLE_USER_HOME=/tmp/gradle-home
RUN --network=none ["/bin/sh", "-c", "set -e; mkdir /out; case \"$TARGETARCH\" in amd64) test -x /opt/ghidra/Ghidra/Features/Decompiler/os/linux_x86_64/decompile;; arm64) cd /opt/ghidra/support/gradle; /opt/gradle/bin/gradle --offline --no-daemon buildNatives; cd /opt/ghidra; for built in Ghidra/Features/Decompiler:decompile Ghidra/Features/Decompiler:sleigh Ghidra/Features/FileFormats:lzfse GPL/DemanglerGnu:demangler_gnu_v2_24 GPL/DemanglerGnu:demangler_gnu_v2_41; do module=${built%:*}; name=${built#*:}; install -D -m 0555 \"$module/build/os/linux_arm_64/$name\" \"/out/$module/os/linux_arm_64/$name\"; done;; *) echo 'ghidra builds for linux/amd64 and linux/arm64 only' >&2; exit 1;; esac"]

# The image Knight runs. Ghidra needs a full Java Development Kit, and its two launch scripts are bash, so both stay;
# nothing is installed. user.home is set for every Java process, since user 65534's own home does not exist and the
# launcher's first process reads no properties file of Ghidra's. A COPY gives the folders it makes the mode of its files, so
# each file here has the bit that lets the tool's user into its folder.
FROM eclipse-temurin:25-jdk-noble@sha256:4b8048a40721206a8880e8cd3a6a699fb3d94be4afb5c8ff587bbd8b303149a1
ENV HOME=/tmp JAVA_TOOL_OPTIONS=-Duser.home=/tmp GHIDRA_HEADLESS_MAXMEM=2G
# The base's packages login and passwd have a published hole and nothing here logs in or changes a password, so both go, and with them the programs
# of theirs that run as root whoever starts them. The step takes away and adds nothing.
RUN --network=none ["dpkg", "--purge", "--force-depends", "--force-remove-essential", "login", "passwd"]
COPY --from=unpack /opt/ghidra /opt/ghidra
COPY --from=natives /out/ /opt/ghidra/
COPY --chmod=0555 check/KnightDecompileOne.java /opt/knight/check/KnightDecompileOne.java
COPY --chmod=0555 export/KnightAnalyzers.java export/KnightAsk.java export/KnightContents.java export/KnightExport.java export/analyzers.txt export/sinks.txt /opt/knight/export/
COPY --chmod=0555 export/entry.sh /opt/knight/export/entry.sh
COPY --from=wrapper --chmod=0555 /out/knight-wrapper /usr/local/bin/knight-wrapper
USER 65534:65534
ENTRYPOINT ["/opt/ghidra/support/analyzeHeadless"]
