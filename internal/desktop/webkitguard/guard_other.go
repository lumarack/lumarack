//go:build !(linux && cgo && gtk3)

package webkitguard

// Install is not available in this build.
func Install(Policy, string, func(error)) error { return ErrUnsupported }
