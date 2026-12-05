package main

import "runtime/debug"

// version is the release version, set at link time by GoReleaser
// (-X main.version=1.0.0, T6.4) and empty in other builds. It is never
// written at run time.
var version string

// appVersion is the version the binary was built as, for `lumarack
// version` and the encrypted backup header: the release version if one was
// stamped, else the module version from the build info, else "unknown".
// The result is at most 64 printable ASCII bytes, else "unknown".
func appVersion() string {
	v := ""
	if bi, ok := debug.ReadBuildInfo(); ok {
		v = bi.Main.Version
	}
	return pickVersion(version, v)
}

// pickVersion returns stamped if it is set, else module, checked as
// appVersion describes.
func pickVersion(stamped, module string) string {
	v := stamped
	if v == "" {
		v = module
	}
	if v == "" || len(v) > 64 {
		return "unknown"
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x21 || v[i] > 0x7e {
			return "unknown"
		}
	}
	return v
}
