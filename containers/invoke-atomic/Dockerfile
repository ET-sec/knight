# invoke-atomic for the emulate lane, built by Knight: PowerShell 7, Invoke-AtomicRedTeam, the listed Atomic Red Team
# tests of allowlist.yaml, and the ssh client PowerShell remoting over SSH runs.
# Upstreams: https://github.com/PowerShell/PowerShell (MIT), https://github.com/redcanaryco/invoke-atomicredteam (MIT),
# https://github.com/redcanaryco/atomic-red-team (MIT), and Ubuntu's openssh-client and the libraries it needs.
#
# The image holds no YAML parser (the owner's answer of 2026-12-22). Invoke-AtomicRedTeam requires powershell-yaml, whose
# bundled YamlDotNet has a known flaw and no fixed release, so that module is left out, the one line of the manifest that
# requires it is emptied below, and Knight-YamlTable.psm1 answers ConvertFrom-Yaml from yaml/, the trees
# scripts/make_atomic_json.py read from the pinned files at review time.
#
# None of them signs a release in a form Knight checks (config/supply/trust.yaml), so the folder is held
# by its pins alone: every file below is fetched by an ADD --checksum line whose address and SHA-256 are an artifact of
# tool.lock, which the Docker build checks before a byte enters the image and supply.pin_problems holds to the lock
# (_checked_adds); no RUN line fetches anything (_fetches); both bases are pinned by the digest of their multi-platform
# index. Every RUN step runs with --network=none, so no step can fetch whatever its command names. Nothing is fetched
# at run time: run.ps1 never runs a test's prerequisite fetch.
#
# PowerShell's own package module, PSResourceGet, is removed as PowerShell is unpacked: nothing here installs a package,
# and in 7.7.1 it still bundles System.Text.Json and Microsoft.Bcl.Cryptography 10.0.14, which have known flaws
# (GHSA-jhxf-6qff-p2jg, GHSA-mr7c-36pq-2g89) that PowerShell's own copies no longer have.
#
# linux/amd64 only. The Ubuntu snapshot archive, which keeps a pinned package forever, serves no arm64 packages, so
# the ssh client's packages are pinned for amd64 alone and a build on any other architecture stops at the check below
# with one fixed line (LIMITATIONS.md). The emulate lane builds and runs on a Linux host.
FROM ubuntu:noble@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391 AS unpack
ADD --checksum=sha256:a65a8c81e51dbc4d4f492c737b0a0c635444107748bfb470b04819932dde79eb https://github.com/PowerShell/PowerShell/releases/download/v7.7.1/powershell-7.7.1-linux-x64.tar.gz /tmp/powershell-7.7.1-linux-x64.tar.gz
RUN --network=none ["/bin/sh", "-c", "test \"$(dpkg --print-architecture)\" = amd64 || { echo 'invoke-atomic builds for linux/amd64 only' >&2; exit 1; }; mkdir -p /opt/microsoft/powershell/7 && tar --no-same-owner -xzf /tmp/powershell-7.7.1-linux-x64.tar.gz -C /opt/microsoft/powershell/7 && chmod -R go-w /opt/microsoft/powershell/7 && chmod 0755 /opt/microsoft/powershell/7/pwsh && rm -r /opt/microsoft/powershell/7/Modules/Microsoft.PowerShell.PSResourceGet"]

# The .NET runtime dependencies image, which holds the libraries the self-contained PowerShell build needs.
FROM mcr.microsoft.com/dotnet/runtime-deps:10.0-noble@sha256:77715ec065db6f182bcccc57fe46b35d526b81d31c0bb0ff951ade2d2adcd414
ENV POWERSHELL_TELEMETRY_OPTOUT=1 POWERSHELL_UPDATECHECK=Off DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 HOME=/tmp
# openssh-client and what it needs beyond the base, from the Ubuntu snapshot of 2026-12-01, installed by dpkg alone.
ADD --checksum=sha256:542aff2395eb912a56833e11a78076342779689d8fede7adcf08d1d6b0d0cd8b https://snapshot.ubuntu.com/ubuntu/20261201T000000Z/pool/main/a/adduser/adduser_3.137ubuntu1_all.deb /tmp/debs/adduser_3.137ubuntu1_all.deb
ADD --checksum=sha256:f3857b0863ac5cfd4263e9bf6cfb1d4be88d5321e4070d5bc2b62b0949e6c86f https://snapshot.ubuntu.com/ubuntu/20261201T000000Z/pool/main/libb/libbsd/libbsd0_0.12.1-1build1.1_amd64.deb /tmp/debs/libbsd0_0.12.1-1build1.1_amd64.deb
ADD --checksum=sha256:f13093e6ef78a4af392ae67106a329783b2703fa51b5b32d25f7ec335fc15f76 https://snapshot.ubuntu.com/ubuntu/20261201T000000Z/pool/main/k/krb5/libkrb5support0_1.20.1-6ubuntu2.12_amd64.deb /tmp/debs/libkrb5support0_1.20.1-6ubuntu2.12_amd64.deb
ADD --checksum=sha256:418e89e180a4869997c1e67c3a60c0288e47ff2c86da64a48acc6a2ae87a1622 https://snapshot.ubuntu.com/ubuntu/20261201T000000Z/pool/main/k/krb5/libk5crypto3_1.20.1-6ubuntu2.12_amd64.deb /tmp/debs/libk5crypto3_1.20.1-6ubuntu2.12_amd64.deb
ADD --checksum=sha256:0679f198b0128179e46cdf956fb2022c23c758664c00bc8efa0382d509683a8a https://snapshot.ubuntu.com/ubuntu/20261201T000000Z/pool/main/k/keyutils/libkeyutils1_1.6.3-3build1_amd64.deb /tmp/debs/libkeyutils1_1.6.3-3build1_amd64.deb
ADD --checksum=sha256:54b88e9bb6a98d6f4792948d6d87a1fdcfbcfef2b98498b59d71208c3cdf2c66 https://snapshot.ubuntu.com/ubuntu/20261201T000000Z/pool/main/k/krb5/libkrb5-3_1.20.1-6ubuntu2.12_amd64.deb /tmp/debs/libkrb5-3_1.20.1-6ubuntu2.12_amd64.deb
ADD --checksum=sha256:c55fd903e1906f38fc9ccf7ecc4f1f38c72a9a417ae2a4642cdcbfd53b3b7677 https://snapshot.ubuntu.com/ubuntu/20261201T000000Z/pool/main/k/krb5/libgssapi-krb5-2_1.20.1-6ubuntu2.12_amd64.deb /tmp/debs/libgssapi-krb5-2_1.20.1-6ubuntu2.12_amd64.deb
ADD --checksum=sha256:6ae45862612eb5d9918a005b882a67b722428cfde06d56bb651d3c04a47f4d2d https://snapshot.ubuntu.com/ubuntu/20261201T000000Z/pool/main/libc/libcbor/libcbor0.10_0.10.2-1.2ubuntu2_amd64.deb /tmp/debs/libcbor0.10_0.10.2-1.2ubuntu2_amd64.deb
ADD --checksum=sha256:3afbc8ddf835049dd4d88275b9d13680e4c4cdd59e191cbd63424152cc08e00e https://snapshot.ubuntu.com/ubuntu/20261201T000000Z/pool/main/libe/libedit/libedit2_3.1-20230828-1build1_amd64.deb /tmp/debs/libedit2_3.1-20230828-1build1_amd64.deb
ADD --checksum=sha256:1dfed970b870e3c949b983f2bcc28e33e1a1207c6cf5a60ee2cb226bb02b1da7 https://snapshot.ubuntu.com/ubuntu/20261201T000000Z/pool/main/libf/libfido2/libfido2-1_1.14.0-1build3_amd64.deb /tmp/debs/libfido2-1_1.14.0-1build3_amd64.deb
ADD --checksum=sha256:5fb4429e9eff60a5b4ddb68ccf0c46ee67066b445794ede5fe181e64c4a8b795 https://snapshot.ubuntu.com/ubuntu/20261201T000000Z/pool/main/o/openssh/openssh-client_9.6p1-3ubuntu13.20_amd64.deb /tmp/debs/openssh-client_9.6p1-3ubuntu13.20_amd64.deb
RUN --network=none ["/bin/sh", "-c", "test \"$(dpkg --print-architecture)\" = amd64 || { echo 'invoke-atomic builds for linux/amd64 only' >&2; exit 1; }; dpkg -i /tmp/debs/*.deb && rm -rf /tmp/debs && ssh -V"]
COPY --from=unpack /opt/microsoft/powershell/7 /opt/microsoft/powershell/7
# The module, unpacked into PowerShell's own module folder. Its install scripts, which fetch from the internet, and its
# docker, kubernetes and sandbox folders are removed, and its manifest's one RequiredModules line is emptied: the step
# fails unless that line is there once, and the self-test holds the edited manifest to its SHA-256.
ADD --checksum=sha256:280fb166ed7c261e80dea30f51e9cdd4f265b4f291b3fab700ea08664f4af5f1 https://devopsgallerystorage.blob.core.windows.net/packages/invoke-atomicredteam.2.3.0.nupkg /tmp/nupkg/invoke-atomicredteam.2.3.0.nupkg
ADD --checksum=sha256:227c971954b4da7bcac0ebc5b6e04644298bc7aa62a5a56df96c0904c0eb3e06 https://raw.githubusercontent.com/redcanaryco/atomic-red-team/a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6/atomics/T1082/T1082.yaml /opt/atomics/T1082/T1082.yaml
ADD --checksum=sha256:19ed67c896923e99e03f5ed824d71e680f03134f8e66b3e7eed513ca1261432c https://raw.githubusercontent.com/redcanaryco/atomic-red-team/a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6/atomics/T1087.001/T1087.001.yaml /opt/atomics/T1087.001/T1087.001.yaml
RUN --network=none ["/opt/microsoft/powershell/7/pwsh", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference = 'Stop'; $m = '/opt/microsoft/powershell/7/Modules'; Expand-Archive /tmp/nupkg/invoke-atomicredteam.2.3.0.nupkg \"$m/Invoke-AtomicRedTeam/2.3.0\"; $d = \"$m/Invoke-AtomicRedTeam/2.3.0\"; Remove-Item -Recurse -Force -LiteralPath \"$d/_rels\", \"$d/package\", \"$d/[Content_Types].xml\"; $i = $d; $p = \"$i/Invoke-AtomicRedTeam.psd1\"; $t = [System.IO.File]::ReadAllText($p); $old = \"RequiredModules   = @('powershell-yaml')\"; if ($t.Split($old).Count -ne 2) { throw 'the module manifest is not the one reviewed' }; [System.IO.File]::WriteAllText($p, $t.Replace($old, 'RequiredModules   = @()')); Remove-Item -Recurse -Force \"$i/docker\", \"$i/kubernetes\", \"$i/sandbox\", \"$i/install-atomicredteam.ps1\", \"$i/install-atomicsfolder.ps1\", /tmp/nupkg; Get-ChildItem -Recurse $m, /opt/atomics | ForEach-Object { if ($_.PSIsContainer) { chmod 0755 $_.FullName } else { chmod 0644 $_.FullName } }; chmod 0755 /opt/atomics"]
# Fixed modes whatever the builder's umask: the folder BuildKit makes takes the same mode, so it
# keeps its execute bits.
COPY --chmod=0555 run.ps1 allowlist.yaml Knight-ExecutionLogger.psm1 Knight-YamlTable.psm1 selftest.ps1 /opt/knight/
COPY --chmod=0555 yaml /opt/knight/yaml/
USER 65534:65534
# The build-time self-test, as the image's own user with no network: the logger leaves one row and the exit code
# follows the test's outcome; each argument with a trailing line feed is refused.
RUN --network=none ["/opt/microsoft/powershell/7/pwsh", "-NoLogo", "-NoProfile", "-NonInteractive", "-File", "/opt/knight/selftest.ps1"]
ENTRYPOINT ["/opt/microsoft/powershell/7/pwsh", "-NoLogo", "-NoProfile", "-NonInteractive", "-File", "/opt/knight/run.ps1"]
