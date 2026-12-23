//go:build linux

package rdpclient

import (
	"context"
	"os"
	"os/exec"

	"github.com/lumarack/lumarack/internal/core/remotex"
)

// remminaPath is the only client started on Linux: it asks for the password
// in its own window.
const remminaPath = "/usr/bin/remmina"

func findClient() (name, path string) {
	if fi, err := os.Stat(remminaPath); err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 {
		return "", ""
	}
	return "Remmina", remminaPath
}

// clientFile is a Remmina profile; building the .rdp file first checks
// every value.
func clientFile(s remotex.RDPSettings) ([]byte, string, error) {
	if _, err := remotex.RDPFile(s); err != nil {
		return nil, "", err
	}
	return remminaProfile(s), ".remmina", nil
}

// startClient runs Remmina with the profile: a fixed path, no shell.
func startClient(path, file string, _ remotex.RDPSettings, env []string) (<-chan struct{}, error) {
	cmd := exec.CommandContext(context.Background(), path, "-c", file) // #nosec G204 -- fixed path, a file this package wrote
	cmd.Env = env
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
