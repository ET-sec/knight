//go:build linux

package main

import (
	"syscall"
	"testing"
)

// fatalOnLinux is SIGSTKFLT, a signal only linux defines, which the Go runtime crashes on when another process sends it.
var fatalOnLinux = []syscall.Signal{syscall.SIGSTKFLT}

// readAsFault is empty on linux, where the runtime sees every signal kill sends as sent by another process.
var readAsFault = map[syscall.Signal]bool{}

func TestTheWrappersPrepareMakesItUndumpable(t *testing.T) {
	if err := prepare(); err != nil {
		t.Fatal(err)
	}
	dumpable, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, syscall.PR_GET_DUMPABLE, 0, 0)
	if errno != 0 || dumpable != 0 {
		t.Fatalf("PR_GET_DUMPABLE gives %d (errno %v), want 0", dumpable, errno)
	}
}
