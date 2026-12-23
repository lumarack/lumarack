package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestServerHasNoLocalShell builds the server as released and checks that it
// holds nothing that can start a shell of its own machine (R0.11, T113): no
// package internal/localterm, no local-terminal handler and no Windows
// pseudo console.
func TestServerHasNoLocalShell(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the server")
	}
	t.Parallel()
	banned := []string{"internal/localterm", "localHandlers", "CreatePseudoConsole", "internal/localfs",
		"localFileHandlers"}
	symbols := func(goos string, tags ...string) string {
		t.Helper()
		bin := filepath.Join(t.TempDir(), "server")
		build := exec.CommandContext(t.Context(), "go", append(append([]string{"build"}, tags...), "-o", bin, ".")...) // #nosec G204
		build.Env = append(os.Environ(), "GOOS="+goos, "GOARCH=amd64", "CGO_ENABLED=0", "GOFLAGS=")
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("building the server for %s: %v\n%s", goos, err, out)
		}
		out, err := exec.CommandContext(t.Context(), "go", "tool", "nm", bin).Output() // #nosec G204
		if err != nil {
			t.Fatalf("listing symbols: %v", err)
		}
		return string(out)
	}
	for _, goos := range []string{"linux", "windows"} {
		got := symbols(goos)
		if !strings.Contains(got, "internal/api.NewServer") {
			t.Fatalf("%s: no symbols to check", goos)
		}
		for _, s := range banned {
			if strings.Contains(got, s) {
				t.Errorf("the %s server holds %q", goos, s)
			}
		}
		list := exec.CommandContext(t.Context(), "go", "list", "-deps", ".")
		list.Env = append(os.Environ(), "GOOS="+goos, "GOFLAGS=")
		deps, err := list.Output()
		if err != nil {
			t.Fatalf("listing dependencies: %v", err)
		}
		for _, pkg := range []string{"internal/localterm", "internal/localfs"} {
			if strings.Contains(string(deps), pkg) {
				t.Errorf("the %s server depends on %s", goos, pkg)
			}
		}
	}
	// The check sees the handlers when they are built in.
	if !strings.Contains(symbols("windows", "-tags", "desktop"), "localHandlers") {
		t.Error("the symbol check would not notice the local terminal")
	}
}
