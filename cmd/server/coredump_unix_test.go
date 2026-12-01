//go:build unix

package main

import (
	"syscall"
	"testing"
)

func TestDisableCoreDumps(t *testing.T) {
	// Not parallel: it changes a process-wide limit.
	if err := disableCoreDumps(); err != nil {
		t.Fatalf("disableCoreDumps: %v", err)
	}
	var lim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_CORE, &lim); err != nil {
		t.Fatalf("getrlimit: %v", err)
	}
	if lim.Cur != 0 || lim.Max != 0 {
		t.Fatalf("RLIMIT_CORE = %+v, want 0/0", lim)
	}
}
