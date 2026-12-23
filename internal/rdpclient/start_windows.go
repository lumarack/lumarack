//go:build windows

package rdpclient

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"

	"golang.org/x/sys/windows"

	"github.com/lumarack/lumarack/internal/core/remotex"
)

// findClient is Windows' own client, in the system directory.
func findClient() (name, path string) {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return "", ""
	}
	path = filepath.Join(system, "mstsc.exe")
	if fi, err := os.Stat(path); err != nil || !fi.Mode().IsRegular() {
		return "", ""
	}
	return "Remote Desktop Connection", path
}

// startClient runs mstsc with the file as its only argument: an absolute
// path, no shell.
func startClient(path, file string, _ remotex.RDPSettings, _ []string) (<-chan struct{}, error) {
	cmd := exec.CommandContext(context.Background(), path, file) // #nosec G204 -- system directory, a file this package wrote
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	return done, nil
}

// clientFile is an .rdp file.
func clientFile(s remotex.RDPSettings) ([]byte, string, error) {
	data, err := remotex.RDPFile(s)
	return data, ".rdp", err
}
