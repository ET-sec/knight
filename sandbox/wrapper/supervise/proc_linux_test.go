//go:build linux

package supervise

import (
	"syscall"
	"testing"
)

func TestPrepareMakesTheProcessUndumpable(t *testing.T) {
	if err := Prepare(); err != nil {
		t.Fatal(err)
	}
	dumpable, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, syscall.PR_GET_DUMPABLE, 0, 0)
	if errno != 0 || dumpable != 0 {
		t.Fatalf("PR_GET_DUMPABLE gives %d (errno %v), want 0", dumpable, errno)
	}
}
