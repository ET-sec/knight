#!/bin/sh
# holder.sh: the OOM-FC holder. It runs in a Knight-owned
# container started under --cgroup-parent <parent> before a tool's container,
# keeps that parent cgroup and its memory.events alive while Knight reads them,
# and on demand prints the parent's counts in Knight's fixed grammar, which
# container.holder_answer parses. It prints that grammar to stdout and writes no
# file; any other output Knight reads as unreadable, so a broken or hostile
# holder leaks no text into a reason, a record, a log line or a report.
#
# Usage:
#   holder.sh hold <parent>   verify, then wait with no end (the entrypoint).
#   holder.sh read <parent>   verify, then print the grammar once and exit.
#
# <parent> is the basename of the per-call parent slice, e.g.
# knight-1ae8ad0d169b.slice (systemd driver) or the cgroupfs leaf name. The
# holder never trusts a path handed in: it finds its OWN cgroup from the cgroup
# file, takes the parent one level up from its leaf scope, and refuses (exit 3,
# no grammar) unless that parent's basename is <parent>.
#
# It must run under --network none --read-only --cap-drop ALL --security-opt
# no-new-privileges:true --user 65534:65534 --cgroupns host. With --cgroupns
# host the single cgroup2 line in the cgroup file names the host-absolute path
# and /sys/fs/cgroup shows the host tree read-only, so the holder reads the
# parent one level above its own docker-<id>.scope leaf. The cgroup files are
# world-readable, so uid 65534 reads them without any capability.
#
# How Knight uses the four counts (the verdict) lives in src/knight, not here;
# this script only reads and prints them. The three paths it reads default to
# the real ones and are overridable by environment only so a unit test can drive
# it against a fake tree; Knight never sets these in production.
set -eu

CGROOT=${KNIGHT_HOLDER_CGROOT:-/sys/fs/cgroup}
SELF_CGROUP=${KNIGHT_HOLDER_SELF_CGROUP:-/proc/self/cgroup}
MOUNTS=${KNIGHT_HOLDER_MOUNTS:-/proc/self/mounts}
PARENT_DIR=""

# The holder's own cgroup path, from the single cgroup2 line "0::/<path>".
own_path() {
	line=$(cat "$SELF_CGROUP")
	# Keep the text after the "0::" of the one cgroup2 line.
	printf '%s' "${line#0::}"
}

# Refuse (exit 3, no grammar) unless the holder's parent cgroup basename is $1.
verify_parent() {
	want=$1
	own=$(own_path)            # /knight.slice/knight-XXXX.slice/docker-<id>.scope
	parent=${own%/*}           # strip the leaf scope: /knight.slice/knight-XXXX.slice
	base=${parent##*/}         # knight-XXXX.slice
	if [ -z "$base" ] || [ "$base" != "$want" ]; then
		exit 3
	fi
	PARENT_DIR="$CGROOT$parent"
	# The parent must carry the memory controller's events, or the read is refused.
	[ -r "$PARENT_DIR/memory.events" ] || exit 3
}

# Print exactly the four grammar lines container.holder_answer parses.
read_counts() {
	events="$PARENT_DIR/memory.events"
	oom_kill=$(sed -n 's/^oom_kill \([0-9][0-9]*\)$/\1/p' "$events")
	oom=$(sed -n 's/^oom \([0-9][0-9]*\)$/\1/p' "$events")
	# procs: the number of child cgroups (container scopes) directly under the
	# parent. Each container Knight places under this parent is one leaf scope, so
	# at "before" there is exactly one, the holder's own; once a tool container
	# joins, there are two. This count is read the same whether Knight reads from
	# the holder's entrypoint or through `docker exec`: an exec'd reader joins the
	# holder's existing leaf scope, so it adds no child to the parent, where a
	# subtree process count would have counted it and lied.
	procs=0
	for scope in "$PARENT_DIR"/*/; do
		[ -d "$scope" ] && procs=$((procs + 1))
	done
	# localevents: 1 when the cgroup2 mount carries the memory_localevents option,
	# so the parent counts only its OWN kills and a descendant's kill would not
	# show; 0 when kills are hierarchical. In a mounts line (device, mountpoint,
	# fstype, options, ...) cgroup2 is the fstype, the third field.
	if grep -q '^[^ ][^ ]* [^ ][^ ]* cgroup2 [^ ]*memory_localevents' "$MOUNTS" 2>/dev/null; then
		localevents=1
	else
		localevents=0
	fi
	# A blank count (a line the controller did not write) is left empty, which
	# fails the grammar's [0-9]+ and reads as unreadable, never as zero.
	printf 'oom_kill %s\noom %s\nprocs %s\nlocalevents %s\n' "$oom_kill" "$oom" "$procs" "$localevents"
}

cmd=${1:-}
case "$cmd" in
	hold)
		verify_parent "${2:?parent}"
		# A handler lets the kernel deliver SIGTERM to this process 1, so a
		# `docker stop` of the holder ends at once instead of waiting the grace.
		trap 'exit 0' TERM INT
		# With --until EPOCH (the call's own `until`, the guard's too) the holder
		# gives up and exits at that time, as the guard does (guard.sh), so a dead
		# Knight does not leave it holding the parent past the call; reconcile
		# stays the backstop. The clock is read every five seconds, so the
		# deadline holds across a sleep of the host. Without --until the holder
		# waits with no end, as before.
		if [ "${3:-}" = "--until" ]; then
			end=${4:-}
			case "$end" in
				"" | *[!0-9]*) echo "hold --until takes a whole number of seconds since 1970" >&2; exit 2 ;;
			esac
			while [ "$(date +%s)" -lt "$end" ]; do sleep 5 & wait $!; done
			exit 0
		fi
		while true; do sleep 86400 & wait $!; done
		;;
	read) verify_parent "${2:?parent}"; read_counts ;;
	*) exit 2 ;;
esac
