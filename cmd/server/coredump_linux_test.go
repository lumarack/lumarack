//go:build linux

package main

import (
	"syscall"
	"testing"
)

// prGetDumpable is PR_GET_DUMPABLE from <linux/prctl.h>.
const prGetDumpable = 3

func TestDisableCoreDumpsClearsDumpable(t *testing.T) {
	// Not parallel: it changes a process-wide flag.
	if err := disableCoreDumps(); err != nil {
		t.Fatalf("disableCoreDumps: %v", err)
	}
	got, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, prGetDumpable, 0, 0)
	if errno != 0 {
		t.Fatalf("prctl(PR_GET_DUMPABLE): %v", errno)
	}
	if got != 0 {
		t.Fatalf("dumpable = %d, want 0", got)
	}
}
