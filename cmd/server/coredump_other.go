//go:build !unix

package main

// disableCoreDumps does nothing on platforms without core dump limits. On
// Windows, crash dumps are controlled by Windows Error Reporting.
func disableCoreDumps() error { return nil }
