//go:build linux

package rdpclient

import (
	"context"
	"net"
	"net/url"
	"os"
	"os/exec"
	"strconv"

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

// startClient gives Remmina an rdp:// address. Remmina's defaults share
// nothing.
func startClient(path, _ string, s remotex.RDPSettings) (<-chan struct{}, error) {
	u := url.URL{Scheme: "rdp", Host: address(s)}
	if s.Username != "" {
		user := s.Username
		if s.Domain != "" {
			user = s.Domain + `\` + user
		}
		u.User = url.User(user)
	}
	cmd := exec.CommandContext(context.Background(), path, "-c", u.String()) // #nosec G204 -- fixed path, one escaped argument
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

// address is host:port for a client that takes no file.
func address(s remotex.RDPSettings) string { return net.JoinHostPort(s.Address, strconv.Itoa(s.Port)) }
