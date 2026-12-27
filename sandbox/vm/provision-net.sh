#!/bin/sh
# knight-net build phase, run as root inside the guest while the VM runs under
# sandbox-build.sb. Installs Docker from its signed apt repository and runs it
# rootless as the user Lima made, with container logs off and no runtime but runc
# registered (decision 0020, as amended). The rootful daemon is stopped and masked.
set -eu
user="${SUDO_USER:?run through sudo}"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q ca-certificates curl gnupg
install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | gpg --dearmor --yes -o /etc/apt/keyrings/docker.gpg
. /etc/os-release
echo "deb [arch=arm64 signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu $VERSION_CODENAME stable" > /etc/apt/sources.list.d/docker.list
apt-get update -q
apt-get install -y -q docker-ce=5:29.9.3-1~ubuntu.24.04~noble docker-ce-cli=5:29.9.3-1~ubuntu.24.04~noble containerd.io=2.4.2-4~ubuntu.24.04~noble docker-ce-rootless-extras=5:29.9.3-1~ubuntu.24.04~noble docker-buildx-plugin=0.39.0-1~ubuntu.24.04~noble docker-compose-plugin=5.7.1-1~ubuntu.24.04~noble uidmap dbus-user-session
# The packages start the rootful daemon; it never runs here (as Lima's own rootless template does).
# containerd.io 2.x ships no containerd.socket, and disabling a unit with no file fails, so the units
# systemd has a file for are found first, and disable must succeed for every one of them. All four
# are masked, which needs no unit file. Each socket goes before its service, so a socket left active
# cannot start its service again between the two.
for unit in docker.socket docker.service containerd.socket containerd.service; do
  if systemctl list-unit-files --no-legend "$unit" | grep -q .; then
    systemctl disable --now "$unit"
  fi
done
systemctl mask docker.service docker.socket containerd.service containerd.socket
# Fail closed: the build goes on only when each of the four reads as masked and none is active.
for unit in docker.service docker.socket containerd.service containerd.socket; do
  if [ "$(systemctl is-enabled "$unit" 2>/dev/null)" != masked ] || systemctl is-active --quiet "$unit"; then
    echo "provision-net: $unit is not masked and inactive after the mask; the build stops" >&2
    exit 1
  fi
done
# A unit the four names miss, from a later package, would start a rootful daemon at the run phase's boot, so every system
# unit file named docker* or containerd* must read masked. The listing runs alone first, so its own failure ends the
# script under set -e. An empty or short answer would read as all masked, so the listing is trusted only when it shows
# each of the four the mask step just masked as masked, as ss is anchored on systemd's socket and pgrep on systemd.
units=$(systemctl list-unit-files --no-legend 'docker*' 'containerd*')
# For the build log, a stopped build's too: the rows judged below, once, each marked as the judged listing.
printf '%s\n' "$units" | awk '{print "provision-net: unit files judged: " $0}'
for unit in docker.service docker.socket containerd.service containerd.socket; do
  if ! printf '%s\n' "$units" | awk -v u="$unit" '$1 == u && $2 == "masked" {f = 1} END {exit !f}'; then
    echo "provision-net: systemctl lists no masked $unit, so its list of unit files is not trusted; the build stops" >&2
    exit 1
  fi
done
unit=$(printf '%s\n' "$units" | awk 'NF && $2 != "masked" && !seen++ {print $1}')
if [ -n "$unit" ]; then
  echo "provision-net: the unit file $unit is not masked after the mask; the build stops" >&2
  exit 1
fi
# A stopped socket unit leaves its file, so what is checked is that nothing listens: no listening Unix
# socket at either rootful path, none whose address holds docker or containerd at all (abstract ones
# included; the rootless daemon is not up yet), and no dockerd or containerd running as root, which also
# covers a daemon told to listen on TCP. A missing or failing ss or pgrep stops the build, never reads
# as nothing.
command -v ss >/dev/null 2>&1 || { echo "provision-net: ss is missing, so no listener can be read; the build stops" >&2; exit 1; }
command -v pgrep >/dev/null 2>&1 || { echo "provision-net: pgrep is missing, so no root daemon can be read; the build stops" >&2; exit 1; }
# ss runs alone first, so its own failure ends the script under set -e; a pipeline would hide it.
sockets=$(ss -Hlx)
listening=$(printf '%s\n' "$sockets" | awk '{print $5}')
# ss exits 0 with an empty or short list when it cannot read the sockets (another network namespace,
# an unreadable /proc), so the list must hold systemd's own socket, which every guest has, or it is
# not trusted.
if ! printf '%s\n' "$listening" | grep -qxF /run/systemd/private; then
  echo "provision-net: ss lists no /run/systemd/private, so its list of listeners is not trusted; the build stops" >&2
  exit 1
fi
for path in /run/docker.sock /run/containerd/containerd.sock; do
  if printf '%s\n' "$listening" | grep -qxF "$path"; then
    echo "provision-net: something listens on the rootful socket $path; the build stops" >&2
    exit 1
  fi
done
# The whole line, not one field: ss prints a name as it is, spaces and all. A guest built once already runs the rootless
# daemon, whose own socket holds the word docker, so a second build stops here too and says why and the way back. That
# listing was measured on the Mac in run 3, at 472855e5: a built guest's ss lists /run/user/501/docker.sock. If a
# listing lacks that socket, the generic message speaks instead.
if printf '%s\n' "$sockets" | grep -q -e docker -e containerd; then
  if printf '%s\n' "$listening" | grep -qx '/run/user/[0-9][0-9]*/docker\.sock'; then
    echo "provision-net: this guest already holds a rootless Docker daemon; build runs once per instance: sandbox/vm/knight-net.sh delete, then create" >&2
  else
    echo "provision-net: a Unix socket named for docker or containerd listens before the rootless daemon exists; the build stops" >&2
  fi
  exit 1
fi
# pgrep exits 0 on a match and 1 on none; anything else is its own failure and stops the build. In a process view that
# shows nothing it also exits 1, the answer it gives for no such daemon, so its answers on the daemons are trusted only
# once it finds systemd running as root, which every guest has. The end of the script runs these checks again.
root_daemons() {
  found=0
  pgrep -u root -x systemd >/dev/null || found=$?
  case "$found" in
    0) ;;
    1) echo "provision-net: pgrep finds no systemd running as root, so its answers on root daemons are not trusted; the build stops" >&2; exit 1 ;;
    *) echo "provision-net: pgrep failed (exit $found) looking for a root systemd; the build stops" >&2; exit 1 ;;
  esac
  for daemon in dockerd containerd; do
    found=0
    pgrep -u root -x "$daemon" >/dev/null || found=$?
    case "$found" in
      0) echo "provision-net: $daemon runs as root; the build stops" >&2; exit 1 ;;
      1) ;;
      *) echo "provision-net: pgrep failed (exit $found) looking for a root $daemon; the build stops" >&2; exit 1 ;;
    esac
  done
}
root_daemons
rm -f /run/docker.sock /run/containerd/containerd.sock
# For the build log: what a real guest holds at the two paths and on its Unix sockets, and the pid pgrep finds for a
# root systemd.
ls -ld /run/docker.sock /run/containerd/containerd.sock 2>&1 || :
ss -Hlx
pgrep -u root -x systemd
# systemd hands a user only the memory and pids controllers by default; the cpu controller
# is what lets a tool's --cpus hold under the rootless daemon (measured at bring-up).
mkdir -p /etc/systemd/system/user@.service.d
cat > /etc/systemd/system/user@.service.d/delegate.conf <<'CONF'
[Service]
Delegate=cpu cpuset io memory pids
CONF
systemctl daemon-reload
# The user's systemd, and with it the daemon, runs with no login session open.
loginctl enable-linger "$user"
uid=$(id -u "$user")
home=$(getent passwd "$user" | cut -d: -f6)
sock="unix:///run/user/$uid/docker.sock"
as_user() {
  runuser -u "$user" -- env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME="$home" \
    XDG_RUNTIME_DIR="/run/user/$uid" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" "$@"
}
as_user systemctl --user start dbus
as_user mkdir -p "$home/.config/docker"
as_user sh -c 'cat > "$HOME/.config/docker/daemon.json"' <<'JSON'
{"log-driver": "none"}
JSON
as_user dockerd-rootless-setuptool.sh install
as_user systemctl --user enable --now docker
# Pinned by index digest and fetched through the user's socket while this phase still has
# the internet (the run phase has none): the image the live tests run, the same one
# sandbox/vm/provision.sh pulls, and Juice Shop at the digest lab/compose.yaml pins.
as_user docker --host "$sock" pull alpine:3.24@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a
as_user docker --host "$sock" pull bkimminich/juice-shop:v20.4.0@sha256:9bbaecc41791f00b002bc65931cc5ff355fbdb941fa72b06558c18dace43197b
apt-get clean
as_user docker --host "$sock" info --format '{{json .SecurityOptions}} cgroup {{.CgroupVersion}} {{.CgroupDriver}} logs {{.LoggingDriver}} runtimes {{json .Runtimes}} version {{.ServerVersion}}'
# The rootful paths stay gone to the end: the units are masked and the rootless daemon listens under /run/user/.
for path in /run/docker.sock /run/containerd/containerd.sock; do
  if [ -e "$path" ]; then
    echo "provision-net: $path came back before the end of the build; the build stops" >&2
    exit 1
  fi
done
# A rootful daemon started since the asserts and told to listen elsewhere leaves both paths absent, so the root process
# checks run again. The rootless daemon runs as the user, so it needs no exemption.
root_daemons
