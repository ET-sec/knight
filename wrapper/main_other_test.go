//go:build !linux

package main

import "testing"

func TestTheWrappersPrepareRefusesOffLinux(t *testing.T) {
	if err := prepare(); err == nil {
		t.Fatal("the wrapper's prepare succeeded on a system with no prctl")
	}
}
