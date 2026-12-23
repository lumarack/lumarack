//go:build !windows && !linux

package rdpclient

import (
	"errors"

	"github.com/lumarack/lumarack/internal/core/remotex"
)

func findClient() (name, path string) { return "", "" }

func startClient(string, string, remotex.RDPSettings, []string) (<-chan struct{}, error) {
	return nil, errors.New("not supported")
}

// clientFile is an .rdp file.
func clientFile(s remotex.RDPSettings) ([]byte, string, error) {
	data, err := remotex.RDPFile(s)
	return data, ".rdp", err
}
