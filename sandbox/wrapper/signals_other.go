//go:build !linux

package main

import "os"

// stackFault is empty off linux, the only system that defines SIGSTKFLT; the wrapper runs only on linux, and this
// file lets its tests build elsewhere.
var stackFault []os.Signal
