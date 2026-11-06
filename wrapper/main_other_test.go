//go:build !linux

package main

import (
	"syscall"
	"testing"
)

// fatalOnLinux is empty here: SIGSTKFLT, the one fatal signal only linux defines, does not exist on this system.
var fatalOnLinux []syscall.Signal

// readAsFault are the signals this system delivers from kill with a fault code, so the Go runtime takes them for a
// fault in its own code and crashes however the wrapper asked for them. The wrapper runs only on linux, where the
// subprocess test covers them.
var readAsFault = map[syscall.Signal]bool{syscall.SIGILL: true, syscall.SIGBUS: true, syscall.SIGSEGV: true}

func TestTheWrappersPrepareRefusesOffLinux(t *testing.T) {
	if err := prepare(); err == nil {
		t.Fatal("the wrapper's prepare succeeded on a system with no prctl")
	}
}
