//go:build linux

package supervise

import "syscall"

// Prepare makes the wrapper undumpable before it starts the tool: prctl(PR_SET_DUMPABLE, 0) through the
// syscall package. A process of the same user, the tool included, then cannot ptrace the wrapper or read its
// memory through /proc. The tool runs dumpable again, since execve resets the flag.
func Prepare() error {
	if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, syscall.PR_SET_DUMPABLE, 0, 0); errno != 0 {
		return errno
	}
	return nil
}
