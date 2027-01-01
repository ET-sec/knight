# The emulate lab's test host: an SSH server with PowerShell 7 as its powershell
# subsystem, which an Atomic Red Team test reaches through a PowerShell remoting session over SSH, and nothing else.
# It starts only with the `emulate` profile, which knight lab up --emulate and the live tests start (lab/emulate-host/README.md).
# Upstreams: https://github.com/PowerShell/PowerShell (MIT) and Ubuntu's openssh-server, openssh-client and the
# libraries they need.
#
# Every file below is fetched by an ADD --checksum line, which the Docker build checks before a byte enters the image;
# the PowerShell tarball and the client's packages are the same artifacts, by the same SHA-256, as invoke-atomic's
# tool.lock, and the four server packages come from the same Ubuntu snapshot. No RUN line fetches anything, and every
# RUN step runs with --network=none. Both bases are pinned by the digest of their multi-platform index.
#
# No key is in the image: the package's own host keys are removed in the step that installs it, and lab.py writes a
# fresh host key and the one authorized key into the emulate-keys volume at each start, through keys.sh.
#
# PowerShell's own package module, PSResourceGet, is removed as PowerShell is unpacked: nothing here installs a package,
# and in 7.7.1 it still bundles System.Text.Json and Microsoft.Bcl.Cryptography 10.0.14, which have known flaws
# (GHSA-jhxf-6qff-p2jg, GHSA-mr7c-36pq-2g89) that PowerShell's own copies no longer have.
#
# linux/amd64 only, as invoke-atomic: the Ubuntu snapshot archive serves no arm64 packages.
FROM ubuntu:noble@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09 AS unpack
ADD --checksum=sha256:a65a8c81e51dbc4d4f492c737b0a0c635444107748bfb470b04819932dde79eb https://github.com/PowerShell/PowerShell/releases/download/v7.7.1/powershell-7.7.1-linux-x64.tar.gz /tmp/powershell-7.7.1-linux-x64.tar.gz
RUN --network=none ["/bin/sh", "-c", "test \"$(dpkg --print-architecture)\" = amd64 || { echo 'the emulate host builds for linux/amd64 only' >&2; exit 1; }; mkdir -p /opt/microsoft/powershell/7 && tar --no-same-owner -xzf /tmp/powershell-7.7.1-linux-x64.tar.gz -C /opt/microsoft/powershell/7 && chmod -R go-w /opt/microsoft/powershell/7 && chmod 0755 /opt/microsoft/powershell/7/pwsh && rm -r /opt/microsoft/powershell/7/Modules/Microsoft.PowerShell.PSResourceGet"]

# The .NET runtime dependencies image, which holds the libraries the self-contained PowerShell build needs.
FROM mcr.microsoft.com/dotnet/runtime-deps:10.0-noble@sha256:14ef568e29509363c849d0817d7cce71220d0c8b14d30911546320c956c09329
ENV POWERSHELL_TELEMETRY_OPTOUT=1 POWERSHELL_UPDATECHECK=Off DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
# openssh-server, openssh-client and what they need beyond the base, from the Ubuntu snapshot of 2026-12-01.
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
ADD --checksum=sha256:36118b862539868408ee056411d6e470068d14c46e5296b29bfb744770f5d2ce https://snapshot.ubuntu.com/ubuntu/20261201T000000Z/pool/main/t/tcp-wrappers/libwrap0_7.6.q-33_amd64.deb /tmp/debs/libwrap0_7.6.q-33_amd64.deb
ADD --checksum=sha256:397e541af11db776ed7facf1674ee37b56e7de51348c9f077d7a283912c4b458 https://snapshot.ubuntu.com/ubuntu/20261201T000000Z/pool/main/u/ucf/ucf_3.0043+nmu1_all.deb /tmp/debs/ucf_3.0043+nmu1_all.deb
ADD --checksum=sha256:111fb22cab9abf220b681f97eefa195ccfacef7d85561772ecef22e88db2d7bb https://snapshot.ubuntu.com/ubuntu/20261201T000000Z/pool/main/o/openssh/openssh-sftp-server_9.6p1-3ubuntu13.20_amd64.deb /tmp/debs/openssh-sftp-server_9.6p1-3ubuntu13.20_amd64.deb
ADD --checksum=sha256:5d0d5eb672ddc27601e2da4e8465c5736dc73375a21bc1cd1834fcb08fb155bf https://snapshot.ubuntu.com/ubuntu/20261201T000000Z/pool/main/o/openssh/openssh-server_9.6p1-3ubuntu13.20_amd64.deb /tmp/debs/openssh-server_9.6p1-3ubuntu13.20_amd64.deb
# dpkg installs the packages, so they stay in its database for an image scan. The package's host keys and its own
# config go; the user the server runs as is made with a fixed id, lab.py's EMULATE_UID, and owns its home
# and the folder the emulate-keys volume mounts on, which a fresh named volume copies, owner only.
RUN --network=none ["/bin/sh", "-c", "test \"$(dpkg --print-architecture)\" = amd64 || { echo 'the emulate host builds for linux/amd64 only' >&2; exit 1; }; DEBIAN_FRONTEND=noninteractive dpkg -i /tmp/debs/*.deb && rm -rf /tmp/debs /etc/ssh/ssh_host_* /etc/ssh/sshd_config /etc/ssh/sshd_config.d && groupadd --gid 10022 atomic && useradd --uid 10022 --gid 10022 --create-home --shell /bin/bash atomic && mkdir -m 0700 /run/emulate && chown 10022:10022 /run/emulate && test -x /usr/sbin/sshd"]
COPY --from=unpack /opt/microsoft/powershell/7 /opt/microsoft/powershell/7
COPY --chmod=0444 sshd_config /etc/ssh/knight_sshd_config
COPY --chmod=0555 keys.sh /opt/knight-lab/keys.sh
USER 10022:10022
WORKDIR /home/atomic
CMD ["/usr/sbin/sshd", "-D", "-e", "-f", "/etc/ssh/knight_sshd_config"]
