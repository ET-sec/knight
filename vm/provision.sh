#!/bin/sh
# knight-re build phase, run as root inside the guest while the VM runs under
# sandbox-build.sb. Installs rootful Docker and gVisor (runsc, systrap) from their
# signed apt repositories, registers runsc, and turns container logs off.
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q ca-certificates curl gnupg
install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | gpg --dearmor --yes -o /etc/apt/keyrings/docker.gpg
curl -fsSL https://gvisor.dev/archive.key | gpg --dearmor --yes -o /etc/apt/keyrings/gvisor.gpg
. /etc/os-release
echo "deb [arch=arm64 signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu $VERSION_CODENAME stable" > /etc/apt/sources.list.d/docker.list
echo "deb [arch=arm64 signed-by=/etc/apt/keyrings/gvisor.gpg] https://storage.googleapis.com/gvisor/releases release main" > /etc/apt/sources.list.d/gvisor.list
apt-get update -q
apt-get install -y -q docker-ce docker-ce-cli containerd.io runsc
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
usermod -aG docker "${SUDO_USER:?run through sudo}"
apt-get clean
docker info --format '{{json .Runtimes}}'
runsc --version
docker version --format '{{.Server.Version}}'
