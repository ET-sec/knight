#!/bin/sh
# The tool tests/test_wrapper_live.py runs under the in-image wrapper, one
# mode per call, named by the first argument. It acts only inside its own
# container, on process 1 (the wrapper) and on its own streams. What it
# attempts is exactly this: hold /proc/1/fd/0 open, write bytes to
# /proc/1/fd/1 and to its own stdout, read /proc/1/mem once, read
# /proc/1/environ once, and outlive its deadline. The test judges each mode by what the harness accepts from the
# wrapper (the frames, the final frame and the exit code), never by what this
# script says about itself.
set -u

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
	sleep 600
	;;
*)
	echo "wrapper-probe: unknown mode ${1:-}" >&2
	exit 2
	;;
esac
