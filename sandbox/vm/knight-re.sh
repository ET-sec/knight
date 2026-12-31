#!/bin/sh
# knight-re: create, start, stop and inspect the VM every artifact call runs in.
#
#   sandbox/vm/knight-re.sh create          create the instance from sandbox/vm/knight-re.yaml
#   sandbox/vm/knight-re.sh build           start under sandbox-build.sb, run sandbox/vm/provision.sh, load the exported images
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
# artifact calls until delete and create make a fresh one. The home is the account's own, from
# the password database as paths.account_home reads it, never $HOME: a caller with HOME pointed
# elsewhere must find the one stamp and generation every other caller finds.
ACCOUNT_HOME=$(dscl . -read "/Users/$(id -un)" NFSHomeDirectory 2>/dev/null | sed -n 's/^NFSHomeDirectory: //p') || ACCOUNT_HOME=
[ -n "$ACCOUNT_HOME" ] && [ -d "$ACCOUNT_HOME" ] || die "the account's home cannot be read from the password database (dscl), so knight-re's state folder has no place; nothing was done"
STATE="$ACCOUNT_HOME/.knight/knight-re"
stamp() { printf '%s/run-booted.%s' "$STATE" "$(printf %s "$LIMA_HOME/$NAME" | shasum -a 256 | cut -c1-16)"; }

# The VM's generation: a name of its own for each instance, which the harness keys its record of what an instance has
# served by, since anything the guest says of itself, its Docker daemon's id among it, is the guest's word. create
# writes it before the instance exists, delete removes it, and nothing else touches it. Beside the stamp, under the same
# key, so the guest can neither read it nor write it.
generation() { s=$(stamp); printf '%s/generation.%s' "$STATE" "${s##*.}"; }

# 32 random bytes in hex, readable by the operator alone, never written over a file or a link that is already there.
new_generation() {
  g=$(generation)
  if [ -e "$g" ] || [ -L "$g" ]; then die "a generation file is already at $g, so an earlier create or delete did not finish; sandbox/vm/knight-re.sh delete, then create"; fi
  id=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
  [ "${#id}" -eq 64 ] || die "/dev/urandom gave no 32 bytes for the generation file"
  mkdir -p "$STATE"
  (umask 077; set -C; printf '%s\n' "$id" >"$g") || die "could not write the generation file $g"
}

# Missing only when the instance folder is gone; a limactl that cannot answer is not "Missing".
state() {
  [ -e "$LIMA_HOME/$NAME" ] || { echo Missing; return; }
  limactl list --format '{{.Status}}' "$NAME" 2>/dev/null || echo Unknown
}

# Which build script made this instance: the SHA-256 of the file the build phase ran, written once it has run to its end,
# beside the stamp, where the guest cannot reach it. knight doctor holds knight-re's to the script of its own checkout, so a
# machine an older script made, with older pins in it, is said and never passes in silence.
built_by() { s=$(stamp); printf '%s/built-by.%s' "$STATE" "${s##*.}"; }
script_sum() { shasum -a 256 "$HERE/provision.sh" | cut -d' ' -f1; }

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
    echo "knight-re: ending host agent $left with SIG$sig" >&2 || true
    kill -s "$sig" $left 2>/dev/null || true
    sleep 3
  done
  [ -z "$(agents)" ] || die "host agent $(agents) did not exit"
}

# The images the run phase uses reach knight-re only here, in the build phase, from the
# folder knight re images export writes on the Mac while Docker Desktop runs: every image
# build on knight-re is refused, and the run phase has no internet. Each manifest line
# reads "<sha256>  <file>  <image id>", and every tar is checked against its line before
# the first one is loaded. The folder sits beside LIMA_HOME, never in it, since Lima reads
# every folder under LIMA_HOME as an instance; src/knight/images.py re_images_folder
# derives the same path from the resolved LIMA_HOME, and both refuse a parent that is /,
# not the operator's or writable by anyone else. The build trusts the manifest it finds, so
# a folder that is a link, not a folder, not the operator's or writable by anyone else is
# refused too, as the export refuses it. It is on the operator's volume, which
# the guest has no mount of, and no profile lets the limactl tree read it. The docker CLI
# gets only PATH, HOME and a config folder holding one placeholder auth, as
# src/knight/confine.py docker_env gives every docker call to a daemon VM root controls,
# so no registry credential reaches it. The wait for Docker's socket comes before every
# check, the manifest is read once into a private copy that both passes read, and each
# tar is loaded from a private copy hashed again once it is made, so the load uses only
# what it checked. A subshell, so its traps are its own. The build's INT and TERM trap does
# not carry into it, and a shell a signal kills may run no EXIT trap, so here each of
# SIGINT, SIGTERM and SIGHUP becomes exit 130 and the EXIT trap removes the private folder.
# The load checks each tar, and after each load the id knight-re gives it; before a call uses an image, the harness holds the id
# knight-re gives its tag to the one the manifest records (src/knight/images.py _re_loaded).
load() (
  trap 'exit 130' INT TERM HUP
  docker=$(command -v docker) || die "docker is not on PATH; the Mac's docker CLI loads the images"
  case "$docker" in /*) ;; *) die "docker on PATH is not a file ($docker)" ;; esac
  # Lima forwards the guest's Docker socket once the daemon is up.
  sock="$(instance_dir)/sock/docker.sock"
  i=0; while [ ! -S "$sock" ] && [ $i -lt 60 ]; do sleep 1; i=$((i+1)); done
  [ -S "$sock" ] || die "knight-re's Docker socket $sock never appeared"
  images="$(dirname "$LIMA_HOME")/knight-re-images"
  [ "$(dirname "$LIMA_HOME")" != / ] || die "LIMA_HOME's parent is /, the top of the disk, so the export folder /knight-re-images is refused"
  [ -O "$(dirname "$LIMA_HOME")" ] || die "$images is refused: LIMA_HOME's parent $(dirname "$LIMA_HOME") is not yours"
  open=$(find "$(dirname "$LIMA_HOME")" -prune \( -perm -020 -o -perm -002 \) -print) || die "$images is refused: cannot read LIMA_HOME's parent $(dirname "$LIMA_HOME")"
  [ -z "$open" ] || die "$images is refused: LIMA_HOME's parent $(dirname "$LIMA_HOME") is writable by its group or by everyone"
  # Nothing exported: nothing is loaded while no reverse engineering profile names a tool, and the harness refuses every
  # call that needs an image. Once a profile in profiles/re stands, a build with no export is a mistake and refuses. A
  # folder that is there is whole.
  if [ ! -e "$images" ] && [ ! -L "$images" ]; then
    for f in "$HERE"/../../profiles/re/*.yaml; do
      [ ! -e "$f" ] || die "$images is not there, and profiles/re names a tool whose image a call needs; run knight re images export with Docker Desktop on and knight-re stopped"
    done
    echo "knight-re: $images is not there, so no image is loaded"
    return 0
  fi
  if [ -e "$images" ] || [ -L "$images" ]; then
    [ ! -L "$images" ] || die "$images is refused: it is a symbolic link"
    [ -d "$images" ] || die "$images is refused: it is not a folder"
    [ -O "$images" ] || die "$images is refused: it is not yours"
    open=$(find "$images" -prune \( -perm -020 -o -perm -002 \) -print) || die "$images is refused: cannot read it"
    [ -z "$open" ] || die "$images is refused: it is writable by its group or by everyone"
  fi
  manifest="$images/manifest"
  # The build trusts the manifest, and hashes each tar in one pass and loads it in the next, so each is held as the
  # folder is: never a link, the operator's own, and writable by nobody else.
  only_yours() {
    [ -O "$1" ] || die "$1 is refused: it is not yours"
    open=$(find "$1" -prune \( -perm -020 -o -perm -002 \) -print) || die "$1 is refused: cannot read it"
    [ -z "$open" ] || die "$1 is refused: it is writable by its group or by everyone"
  }
  [ ! -L "$manifest" ] || die "$manifest is refused: it is a symbolic link"
  [ -f "$manifest" ] || die "$manifest is missing; run knight re images export with Docker Desktop on and knight-re stopped"
  only_yours "$manifest"
  # Private to this load and removed on every exit: the one copy of the manifest both passes read, the docker CLI's
  # config folder, and each tar's copy while it loads. The EXIT trap is set before mktemp runs: a signal that lands
  # while it runs is held until the assignment is done, so the trap then finds the folder it made in $work. The
  # template names the folder, since a bare mktemp -d on macOS takes the user's folder under /var/folders first.
  work=
  trap '[ -z "$work" ] || rm -rf "$work"' EXIT
  work=$(mktemp -d "${TMPDIR:-/tmp}/knight-re-load.XXXXXXXX")
  cp "$manifest" "$work/manifest" || die "cannot read $manifest"
  [ -s "$work/manifest" ] || die "$manifest names no image"
  while read -r sum file id extra || [ -n "${sum:-}" ]; do
    printf '%s\n' "$sum" | grep -Eqx '[0-9a-f]{64}' || die "a manifest line's SHA-256 is not 64 hexadecimal digits: $sum"
    printf '%s\n' "$file" | grep -Eqx '[A-Za-z0-9][A-Za-z0-9._-]*\.tar' || die "the manifest names $file, which is not a tar file in $images"
    printf '%s\n' "$id" | grep -Eqx 'sha256:[0-9a-f]{64}' || die "the manifest line for $file names no image id"
    [ -z "$extra" ] || die "the manifest line for $file has more than three fields"
    [ ! -L "$images/$file" ] || die "$images/$file is refused: it is a symbolic link"
    [ -f "$images/$file" ] || die "$images/$file is missing"
    only_yours "$images/$file"
    [ "$(shasum -a 256 "$images/$file" | cut -d' ' -f1)" = "$sum" ] || die "$images/$file does not match its SHA-256 in the manifest"
  done <"$work/manifest"
  home=$(cd "$HOME" && pwd -P)
  cfg="$work/config"
  mkdir "$cfg"
  printf '%s\n' '{"auths": {"knight.invalid": {}}}' >"$cfg/config.json"
  # One tar at a time, so the copies take the space of the largest tar alone. A tar changed in the folder since the
  # pass above no longer matches, and nothing more is loaded. cp's error is read in the C locale, so a copy that
  # fails for lack of space in the temporary folder is refused as that. The exec keeps cp a child of this subshell, as
  # it was outside the command substitution, so a signal sent to the load reaches the shell whose traps clean up.
  while read -r sum file id extra || [ -n "${sum:-}" ]; do
    if ! err=$(exec env LC_ALL=C cp "$images/$file" "$work/image.tar" 2>&1); then
      case "$err" in
        *"No space left on device"*) die "no space is left in the temporary folder ${work%/*} for a copy of $images/$file; the load needs free space there for the largest tar" ;;
      esac
      printf '%s\n' "$err" >&2
      die "cannot read $images/$file"
    fi
    [ "$(shasum -a 256 "$work/image.tar" | cut -d' ' -f1)" = "$sum" ] || die "$images/$file no longer matches its SHA-256 in the manifest; it is not loaded"
    env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin HOME="$home" DOCKER_CONFIG="$cfg" \
      "$docker" --host "unix://$sock" load -i "$work/image.tar" >/dev/null || die "docker load failed for $file"
    # knight-re must now hold an image with the id the Mac recorded for this tar, so the build itself answers whether an
    # id survives the way from Docker Desktop to knight-re. Nothing the guest prints is shown, and nothing more loads.
    got=$(env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin HOME="$home" DOCKER_CONFIG="$cfg" \
      "$docker" --host "unix://$sock" image inspect --format '{{.Id}}' "$id" 2>/dev/null) || got=
    [ "$got" = "$id" ] || die "knight-re holds no image with the id the manifest records for $file ($id); nothing more is loaded"
    rm -f "$work/image.tar"
    echo "knight-re: loaded $file ($id)"
  done <"$work/manifest"
)

case "${1:-}" in
  create)
    [ "$(state)" = Missing ] || die "instance already exists ($(state))"
    new_generation
    limactl create --tty=false --name "$NAME" "$HERE/knight-re.yaml"
    rm -f "$(stamp)"
    ;;
  build)
    # The build profile allows the internet, so it never boots a disk that has run artifact calls.
    [ ! -e "$(stamp)" ] || die "knight-re has run artifact calls since it was created; sandbox/vm/knight-re.sh delete, then create"
    [ "$(state)" = Stopped ] || die "instance is $(state); stop it first"
    # Before the boot, so a build whose load would refuse never starts the VM or fills it.
    [ -e "$(dirname "$LIMA_HOME")/knight-re-images" ] || [ -L "$(dirname "$LIMA_HOME")/knight-re-images" ] || ! ls "$HERE"/../../profiles/re/*.yaml >/dev/null 2>&1 || die "$(dirname "$LIMA_HOME")/knight-re-images is not there, and profiles/re names a tool whose image a call needs; run knight re images export with Docker Desktop on and knight-re stopped"
    # The VM never stays up under the build profile: every exit stops it, whether
    # provisioning succeeds, fails, times out, is interrupted or loses its terminal (SIGHUP).
    # The stop ignores a second signal, so a second Ctrl-C or SIGHUP cannot cut it short.
    # A start would leave the run mark, after which build refuses this instance, so a load cut short, by a refusal
    # or a signal, says not to start it; the load runs alone, so set -e stops it at any step that fails.
    loading=
    trap 'trap "" INT TERM HUP; stop; [ -z "$loading" ] || echo "knight-re: knight-re holds no full set of images, so do not start it; run knight re images export, then sandbox/vm/knight-re.sh build again" >&2 || true' EXIT
    trap 'exit 130' INT TERM HUP
    boot build
    sum=$(script_sum)
    rm -f "$(built_by)"
    limactl shell "$NAME" -- sudo sh -s <"$HERE/provision.sh" || die "provision.sh failed; knight-re stopped"
    [ "$(script_sum)" = "$sum" ] || die "sandbox/vm/provision.sh changed while it ran, so nothing says which script made this instance; build again"
    mkdir -p "$STATE"
    (umask 077; set -C; printf '%s\n' "$sum" >"$(built_by)")
    # Before the trap stops the VM: the build profile is the only phase that loads images.
    loading=yes
    load
    loading=
    ;;
  start) boot run ;;
  stop) stop ;;
  delete)
    s=$(stamp); g=$(generation); b=$(built_by); stop
    # An instance that is already gone, as after a create that failed, still leaves its files to remove.
    [ "$(state)" = Missing ] || limactl delete -f "$NAME"
    rm -f "$s" "$g" "$b"
    ;;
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
