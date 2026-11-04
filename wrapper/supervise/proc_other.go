//go:build !linux

package supervise

import "errors"

// Prepare refuses on every system but linux, where prctl makes the wrapper undumpable; the wrapper runs only
// inside a linux container, and a wrapper that cannot hide its memory must not start a tool.
func Prepare() error {
	return errors.New("supervise: the wrapper runs only on linux, where prctl makes it undumpable")
}
