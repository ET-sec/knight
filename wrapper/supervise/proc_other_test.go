//go:build !linux

package supervise

import "testing"

func TestPrepareRefusesOffLinux(t *testing.T) {
	if err := Prepare(); err == nil {
		t.Fatal("Prepare succeeded on a system with no prctl")
	}
}
