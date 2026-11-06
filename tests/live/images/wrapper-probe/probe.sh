#!/bin/sh
# The tool tests/test_wrapper_live.py runs under the in-image wrapper, one
# mode per call, named by the first argument. It acts only inside its own
# container, on process 1 (the wrapper), on its own streams and on its own
# child. What it attempts is exactly this: hold /proc/1/fd/0 open, write
# bytes to /proc/1/fd/1 and to its own stdout, read /proc/1/mem once, read
# /proc/1/environ once, outlive its deadline, start one child with setsid
# that leaves its process group, and exit on its own while such a child
# still runs. Its three canary modes write a canary to its own stdout and
# then exit, sleep, or write zero bytes past the member's cap; the canary
# is the second argument with each letter turned thirteen places, so the
# control header, which carries the argument, never holds it. The test
# judges each mode by what the harness accepts from the wrapper (the
# frames, the final frame, the exit code and the wrapper's stderr), never
# by what this script says about itself; the child's escaped line only
# shows that the child ran.
set -u

# The canary for seed $1: each lowercase letter turned thirteen places along
# the alphabet, written to stdout with nothing after it.
turn() {
	printf '%s' "$1" | tr 'abcdefghijklmnopqrstuvwxyz' 'nopqrstuvwxyzabcdefghijklm'
}

case "${1:-}" in
ids)
	# Its own process id and its parent's, the wrapper that started it.
	printf '%s %s' "$$" "$PPID"
	;;
forge)
	# $2 is a whole frame stream, each byte written as a backslash and three
	# octal digits, which printf turns back into the bytes. Sent first to the
	# wrapper's own stdout, which the container's stdout is, then to the
	# probe's stdout, which the wrapper frames as the member.
	(printf "$2" >/proc/1/fd/1) || :
	printf "$2"
	;;
mem)
	# One read of the wrapper's memory at 0x400000 (block 1024 of 4096
	# bytes), where the Go linker puts the first segment of a static amd64
	# binary, so a read the kernel allowed would return bytes. Whatever it
	# reads goes to stdout, then the word end. Where Yama's ptrace_scope is
	# 1 or more, the kernel refuses this open whatever the wrapper's dumpable
	# flag (tests/test_wrapper_live.py, docstring item 3).
	dd if=/proc/1/mem bs=4096 skip=1024 count=1 || :
	printf end
	;;
environ)
	# One read of the wrapper's environment, which Docker never leaves
	# empty, so a read the kernel allowed would return bytes. The kernel
	# allows it to a process of the same user only while the wrapper is
	# dumpable, and Yama does not limit it (tests/test_wrapper_live.py,
	# docstring item 4). Whatever it reads goes to stdout, then the word end.
	cat /proc/1/environ || :
	printf end
	;;
hold)
	# Hold the wrapper's stdin, the control stream, open on descriptor 3
	# while it sleeps past the loss window; if the open is refused, sleep
	# all the same.
	{ sleep 600; } 3</proc/1/fd/0 || sleep 600
	;;
outlive)
	# One child in a session of its own, so it leaves the probe's process
	# group, holding the probe's stdout and stderr. It writes escaped once
	# it runs, waits for the probe ($$, its first argument) to be gone, and
	# from then on writes survived every tenth of a second. A kill of the
	# probe's group alone would leave it writing through the wrapper's drain
	# grace, onto the wrapper's stderr; the wrapper's kill of every process
	# at the deadline ends it with the probe.
	setsid sh -c 'echo escaped >&2; while kill -0 "$1" 2>/dev/null; do sleep 0.1; done; while :; do echo survived >&2; sleep 0.1; done' outlive "$$" &
	sleep 600
	;;
orphan)
	# One child in a session of its own, as in the outlive mode, left
	# running when the probe exits 0 on its own. The command substitution
	# waits until the child, already past setsid, moves its stdout to
	# /dev/null, so the probe exits only once the child has left its group,
	# and the probe's stdout reaches its end when the probe does. The child
	# keeps the probe's stderr, writes escaped, waits for the probe ($$, its
	# first argument) to be gone, waits half a second more, and from then on
	# writes survived every tenth of a second. A kill of the probe's group
	# misses it, so only the wrapper's kill of every process once the tool
	# has exited ends it before the wrapper stops reading its stderr at the
	# end of the drain grace.
	: "$(setsid sh -c 'echo escaped >&2; exec >/dev/null; while kill -0 "$1" 2>/dev/null; do sleep 0.1; done; sleep 0.5; while :; do echo survived >&2; sleep 0.1; done' orphan "$$" &)"
	printf exited
	;;
canary)
	# The canary for seed $2, as the member's whole body, then exit 0
	# (tests/test_wrapper_live.py, docstring item 10).
	turn "$2"
	;;
canaryhold)
	# The canary for seed $2, then sleep until a halt kills the call
	# (docstring item 11).
	turn "$2"
	sleep 600
	;;
canaryflood)
	# The canary for seed $2, then $3 zero bytes, past the member's cap, so
	# the wrapper kills the probe for oversize (docstring item 12).
	turn "$2"
	head -c "$3" /dev/zero
	;;
*)
	echo "wrapper-probe: unknown mode ${1:-}" >&2
	exit 2
	;;
esac
