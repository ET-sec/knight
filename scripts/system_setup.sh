#!/usr/bin/env bash
# Makes a fresh Kali or Ubuntu ready for one job of ci.yml, run by scripts/ci_job.py. Run as root, on a machine made
# for the job: it installs the system's own Docker and Python, adds the user knight with sudo and no password, and puts the
# commit checked out in the clone $1 into that user's home.
#
#   sudo bash scripts/system_setup.sh /path/to/clone
set -euo pipefail

clone="$1"
export DEBIAN_FRONTEND=noninteractive
. /etc/os-release
# Compose and buildx are packages of their own, under names that differ, and on Kali so is Docker's client.
case "$ID" in
  ubuntu) docker=(docker.io docker-buildx docker-compose-v2) ;;
  kali) docker=(docker.io docker-cli docker-buildx docker-compose) ;;
  *) echo "no package names for $ID"; exit 1 ;;
esac
# A machine just booted may still hold apt's lock for its own daily update.
apt-get -o DPkg::Lock::Timeout=300 update -q
apt-get -o DPkg::Lock::Timeout=300 install -yq --no-install-recommends "${docker[@]}" bzip2 ca-certificates curl git gpg gpg-agent gpgv iproute2 iptables jq \
  openssh-client procps python3 python3-venv sudo tcpdump
systemctl enable --now docker
id knight >/dev/null 2>&1 || useradd --create-home --home-dir /srv/knight --shell /bin/bash knight
usermod --append --groups docker knight
echo 'knight ALL=(ALL) NOPASSWD: ALL' >/etc/sudoers.d/knight
chmod 0440 /etc/sudoers.d/knight
# A clone of the clone holds what is committed, with the file modes git keeps, whatever file system $1 lies on. On a
# Windows drive the folder belongs to nobody Linux knows, which git refuses unless it is told.
rm -rf /srv/knight/clone
git config --global --add safe.directory '*'
git clone -q --depth 1 --no-tags "file://$clone" /srv/knight/clone
chown -R knight:knight /srv/knight/clone

runuser -u knight -- env HOME=/srv/knight bash -euo pipefail <<'AS_KNIGHT'
cd /srv/knight/clone
python3 -m venv /srv/knight/venv
/srv/knight/venv/bin/pip install --require-hashes -r requirements-dev.txt
# The build of Open Policy Agent the jobs of ci.yml take, at the version and SHA-256 src/knight/opa.py names.
version="$(grep -oE '^VERSION = "[0-9.]+"' src/knight/opa.py | cut -d'"' -f2)"
want="$(grep -oE '"opa_linux_amd64": "[0-9a-f]{64}"' src/knight/opa.py | cut -d'"' -f4)"
curl -sSL --proto '=https' --retry 3 -o /srv/knight/opa "https://github.com/open-policy-agent/opa/releases/download/v${version}/opa_linux_amd64"
echo "$want  /srv/knight/opa" | sha256sum --check --strict -
install -m 0755 /srv/knight/opa /srv/knight/venv/bin/opa
AS_KNIGHT

# What this run speaks of.
echo "system: ${PRETTY_NAME}, kernel $(uname -r), $(nproc) cores, $(free -m | awk '/^Mem/{print $2}') MB, disk free $(df -h --output=avail /srv | tail -1 | tr -d ' ')"
echo "commit: $(runuser -u knight -- git -C /srv/knight/clone rev-parse HEAD)"
runuser -u knight -- /srv/knight/venv/bin/python --version
runuser -u knight -- docker version --format 'docker client {{.Client.Version}}, server {{.Server.Version}}'
runuser -u knight -- docker info --format 'storage {{.Driver}}, cgroup {{.CgroupDriver}} v{{.CgroupVersion}}, {{.SecurityOptions}}'
runuser -u knight -- docker compose version
