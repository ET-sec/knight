//go:build linux

package main

import (
	"os"
	"syscall"
)

// stackFault is SIGSTKFLT, which only linux defines. Sent by another process, it crashes a Go program with a stack
// dump, so the wrapper takes and drops it with the rest of absorbed.
var stackFault = []os.Signal{syscall.SIGSTKFLT}
