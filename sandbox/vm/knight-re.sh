#!/bin/sh
# knight-re: create, start, stop and inspect the VM every artifact call runs in.
#
#   sandbox/vm/knight-re.sh create          create the instance from sandbox/vm/knight-re.yaml
#   sandbox/vm/knight-re.sh build           start under sandbox-build.sb and run sandbox/vm/provision.sh
#   sandbox/vm/knight-re.sh start           start under sandbox-run.sb (no IP route at all)
#   sandbox/vm/knight-re.sh stop            graceful stop, then force after 60 s
#   sandbox/vm/knight-re.sh delete          stop and delete the instance and its disk
#   sandbox/vm/knight-re.sh update          copy sandbox/vm/knight-re.yaml over the stopped instance's config
#   sandbox/vm/knight-re.sh status          instance state and the loaded sandbox profile
#
# The whole limactl process tree, host agent included, runs inside a macOS sandbox
# profile. Lima's user-mode network dials out from the host agent on the guest's
# behalf, so the profile is the guest's network boundary, and VM root cannot change it.
# The tree starts with a scrubbed environment and from /, so it carries none of the
# caller's tokens or agent sockets. The instance lives on an encrypted volume,
# /Volumes/CyberLab unless LIMA_HOME names a folder of your own; nothing starts when that
# volume is not open. What to put there (section 2), recipe and residual risks:
# docs/runtime.md.
set -eu

NAME=knight-re
HERE=$(cd "$(dirname "$0")" && pwd -P)
: "${LIMA_HOME:=/Volumes/CyberLab/vms}"
export LIMA_HOME

die() { echo "knight-re: $*" >&2; exit 1; }

case "$LIMA_HOME" in
  /Volumes/CyberLab/*) [ -d /Volumes/CyberLab ] || die "the encrypted volume /Volumes/CyberLab is not open; open it, or set LIMA_HOME to a folder on your own (docs/runtime.md, section 2)" ;;
esac
[ -d "$LIMA_HOME" ] || die "$LIMA_HOME does not exist"
# Absolute from here on: boot changes to / before it starts Lima.
LIMA_HOME=$(cd "$LIMA_HOME" && pwd -P)
export LIMA_HOME
command -v limactl >/dev/null 2>&1 || die "limactl is not on PATH"

instance_dir() { (cd "$LIMA_HOME/$NAME" && pwd -P); }

# Outside every profile's reach, under the operator's home and keyed on the instance's
# resolved path: a run boot leaves this stamp, and build refuses an instance that has run
# artifact calls until delete and create make a fresh one.
STATE="$HOME/.knight/knight-re"
stamp() { printf '%s/run-booted.%s' "$STATE" "$(printf %s "$LIMA_HOME/$NAME" | shasum -a 256 | cut -c1-16)"; }

# Missing only when the instance folder is gone; a limactl that cannot answer is not "Missing".
state() {
  [ -e "$LIMA_HOME/$NAME" ] || { echo Missing; return; }
  limactl list --format '{{.Status}}' "$NAME" 2>/dev/null || echo Unknown
}

# Docker Desktop's VM and knight-re never run together on an 8 GiB Mac (the same
# processes confine.docker_desktop_vm_running looks for).
desktop_running() { pgrep -qf 'com.docker.virtualization|com.docker.hyperkit|com.docker.krun'; }

# Host agents for this instance: argv[0] is limactl, argv[1] is hostagent, and the
# pidfile is this instance's. Matching fields, never the whole line, keeps this
# function from finding its own awk, whose argv carries the path.
agents() {
  ps -axo pid=,command= | awk -v f="$(instance_dir)/ha.pid" '
    $2 ~ /(^|\/)limactl$/ && $3 == "hostagent" { for (i = 4; i < NF; i++) if ($i == "--pidfile" && $(i + 1) == f) print $1 }'
}

boot() {
  profile=$1
  [ "$(state)" = Stopped ] || die "instance is $(state); stop it first"
  # A host agent left from an earlier boot keeps the SSH port, and the new one then
  # answers nothing (seen 2026-10-23).
  [ -z "$(agents)" ] || die "a host agent from an earlier boot is still running ($(agents | tr '\n' ' ')); run sandbox/vm/knight-re.sh stop"
  # The profiles allow port 60022 on every address the Mac owns, so the port must be free
  # everywhere, TCP and UDP, before Lima's forwarder takes 127.0.0.1:60022.
  # lsof's exit status says whether every selector matched, so read its output instead.
  if [ -n "$(lsof -nP -t -iTCP:60022 -iUDP:60022 2>/dev/null)" ]; then die "something already uses port 60022 (lsof -nP -iTCP:60022 -iUDP:60022)"; fi
  if desktop_running; then die "Docker Desktop is running; quit it first (both VMs do not fit in memory)"; fi
  # knight-net does not fit beside knight-re either (decision 0020, as amended): any Lima host agent whose pidfile is
  # knight-net's, under any Lima home, matched by fields as agents matches this instance's.
  if ps -axo pid=,command= | awk '$2 ~ /(^|\/)limactl$/ && $3 == "hostagent" { for (i = 4; i < NF; i++)
      if ($i == "--pidfile" && $(i + 1) ~ /\/knight-net\/ha\.pid$/) found = 1 } END { exit !found }'; then
    die "knight-net is running; sandbox/vm/knight-net.sh stop first (both VMs do not fit in memory)"
  fi
  dir=$(instance_dir)
  lima_home=$(cd "$LIMA_HOME" && pwd -P)
  # Lima merges these into every instance it starts; knight-re's config is its own file only.
  for f in override.yaml default.yaml; do
    [ ! -e "$lima_home/_config/$f" ] || die "$lima_home/_config/$f exists; Lima would merge it into knight-re"
  done
  # The config the VM boots with is exactly the template in this repository, never what a running tree left.
  if [ -L "$dir/lima.yaml" ] || ! cmp -s "$HERE/knight-re.yaml" "$dir/lima.yaml"; then
    die "this machine was made from another sandbox/vm/knight-re.yaml than this Knight has, as after an update of Knight, or its own config was changed, so it is not started. Make it anew: sandbox/vm/knight-re.sh delete, which removes the machine and its disk, then sandbox/vm/knight-re.sh create, and build and start as the first time. Only if you edited the template yourself: sandbox/vm/knight-re.sh update copies it in"
  fi
  home=$(cd "$HOME" && pwd -P)
  limactl_path=$(realpath "$(command -v limactl)")
  # The tree's own temp folder, inside the one folder the profiles let it write.
  rm -rf "$dir/tmp"
  mkdir -m 0700 "$dir/tmp"
  # The markers let doctor name the loaded profile (sandbox_check on the host agent).
  # Removed first and created with noclobber, so a planted symlink is never followed.
  rm -f "$dir/run.marker" "$dir/build.marker"
  (set -C; : >"$dir/run.marker"; : >"$dir/build.marker")
  if [ "$profile" = run ]; then
    mkdir -p "$STATE"
    : >"$(stamp)"
  fi
  cd /
  env -i HOME="$home" PATH=/usr/bin:/bin:/usr/sbin:/sbin LIMA_HOME="$lima_home" TMPDIR="$dir/tmp" \
    sandbox-exec -D "INSTANCE_DIR=$dir" -D "VM_DIR=$HERE" -D "HOME=$home" \
      -D "LIMA_HOME=$lima_home" -D "LIMACTL=$limactl_path" -f "$HERE/sandbox-$profile.sb" \
      "$limactl_path" start --tty=false --timeout 5m "$NAME"
}

stop() {
  case "$(state)" in
    Running) limactl stop "$NAME" >/dev/null 2>&1 & pid=$!
             i=0; while kill -0 "$pid" 2>/dev/null && [ $i -lt 60 ]; do sleep 1; i=$((i+1)); done
             if kill -0 "$pid" 2>/dev/null; then kill "$pid" 2>/dev/null || true; limactl stop -f "$NAME" >/dev/null 2>&1 || true; fi ;;
    Missing) return 0 ;;
    *) limactl stop -f "$NAME" >/dev/null 2>&1 || true ;;
  esac
  # limactl can report the VM stopped while its host agent lives on, still holding the
  # SSH port. Wait for every agent of this instance to exit, then end any that remain.
  i=0; while [ -n "$(agents)" ] && [ $i -lt 15 ]; do sleep 1; i=$((i+1)); done
  for sig in TERM KILL; do
    left=$(agents); [ -z "$left" ] && return 0
    echo "knight-re: ending host agent $left with SIG$sig" >&2
    kill -s "$sig" $left 2>/dev/null || true
    sleep 3
  done
  [ -z "$(agents)" ] || die "host agent $(agents) did not exit"
}

case "${1:-}" in
  create)
    [ "$(state)" = Missing ] || die "instance already exists ($(state))"
    limactl create --tty=false --name "$NAME" "$HERE/knight-re.yaml"
    rm -f "$(stamp)"
    ;;
  build)
    # The build profile allows the internet, so it never boots a disk that has run artifact calls.
    [ ! -e "$(stamp)" ] || die "knight-re has run artifact calls since it was created; sandbox/vm/knight-re.sh delete, then create"
    [ "$(state)" = Stopped ] || die "instance is $(state); stop it first"
    # The VM never stays up under the build profile: every exit stops it, whether
    # provisioning succeeds, fails, times out or is interrupted.
    trap 'stop' EXIT
    trap 'exit 130' INT TERM
    boot build
    limactl shell "$NAME" -- sudo sh -s <"$HERE/provision.sh" || die "provision.sh failed; knight-re stopped"
    ;;
  start) boot run ;;
  stop) stop ;;
  delete) s=$(stamp); stop; limactl delete -f "$NAME"; rm -f "$s" ;;
  update)
    [ "$(state)" = Stopped ] || die "instance is $(state); stop it first"
    # Removed first, so a symlink planted in its place is never written through.
    rm -f "$(instance_dir)/lima.yaml"
    cp "$HERE/knight-re.yaml" "$(instance_dir)/lima.yaml"
    echo "knight-re: config updated from sandbox/vm/knight-re.yaml"
    ;;
  status)
    echo "state: $(state)"
    if [ "$(state)" = Running ]; then echo "host agent pid: $(cat "$(instance_dir)/ha.pid")"; fi
    ;;
  *) sed -n '3,10p' "$0" | sed 's/^# //'; exit 2 ;;
esac
