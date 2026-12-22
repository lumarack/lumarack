//go:build !windows && !linux

package rdpclient

import (
	"errors"

	"github.com/lumarack/lumarack/internal/core/remotex"
)

func findClient() (name, path string) { return "", "" }

func startClient(string, string, remotex.RDPSettings) (<-chan struct{}, error) {
	return nil, errors.New("not supported")
}
