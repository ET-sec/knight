#!/bin/sh
# knight-re build phase, run as root inside the guest while the VM runs under
# sandbox-build.sb. Installs rootful Docker from its signed apt repository and gVisor
# (runsc, systrap) from one named release, registers runsc, and turns container logs off.
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q ca-certificates curl gnupg
install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | gpg --dearmor --yes -o /etc/apt/keyrings/docker.gpg
. /etc/os-release
echo "deb [arch=arm64 signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu $VERSION_CODENAME stable" > /etc/apt/sources.list.d/docker.list
apt-get update -q
apt-get install -y -q docker-ce=5:29.9.3-1~ubuntu.24.04~noble docker-ce-cli=5:29.9.3-1~ubuntu.24.04~noble containerd.io=2.4.2-4~ubuntu.24.04~noble docker-ce-rootless-extras=5:29.9.3-1~ubuntu.24.04~noble docker-buildx-plugin=0.39.0-1~ubuntu.24.04~noble docker-compose-plugin=5.7.1-1~ubuntu.24.04~noble
# gVisor is the wall around each tool, so it comes by one named release and the SHA-256 of its
# arm64 archive, never as the newest of the day: its apt repository serves a new one almost
# daily. runsc starts the programs in gvisor-bin, which it looks for beside itself.
apt-get install -y -q bzip2
curl -fsSL -o /root/gvisor.tar.bz2 https://github.com/gvisor/gvisor/releases/download/release-20261214.0/gvisor-aarch64.tar.bz2
echo "2d29d9f370685c7c16409392a293432075e65e76cbf8ac1f2179c6ce12b6118b  /root/gvisor.tar.bz2" | sha256sum -c -
tar -xjf /root/gvisor.tar.bz2 --no-same-owner --no-same-permissions -C /usr/bin runsc gvisor-bin
rm -f /root/gvisor.tar.bz2
mkdir -p /etc/docker
cat > /etc/docker/daemon.json <<'JSON'
{
  "log-driver": "none",
  "runtimes": {
    "runsc": {"path": "/usr/bin/runsc", "runtimeArgs": ["--platform=systrap"]}
  }
}
JSON
systemctl restart docker
# The one image the live and gVisor tests run, pinned by index digest, fetched while this
# phase still has the internet (the run phase has none).
docker pull alpine:3.24@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a
usermod -aG docker "${SUDO_USER:?run through sudo}"
apt-get clean
docker info --format '{{json .Runtimes}}'
runsc --version
docker version --format '{{.Server.Version}}'
