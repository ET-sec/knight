//go:build linux

package main

import (
	"syscall"
	"testing"
)

func TestTheWrappersPrepareMakesItUndumpable(t *testing.T) {
	if err := prepare(); err != nil {
		t.Fatal(err)
	}
	dumpable, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, syscall.PR_GET_DUMPABLE, 0, 0)
	if errno != 0 || dumpable != 0 {
		t.Fatalf("PR_GET_DUMPABLE gives %d (errno %v), want 0", dumpable, errno)
	}
}
