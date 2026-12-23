//go:build linux

package rdpclient

import (
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/remotex"
)

// The client gets the environment the app was started with, not the one the
// desktop changed for its webview.
func TestStartClientEnv(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", "/private/webview")
	// sh -c takes the "file" as its script.
	script := `test "$XDG_DATA_HOME" = /home/u/data`
	done, err := startClient("/bin/sh", "if "+script+"; then exit 0; else sleep 30; fi", remotex.RDPSettings{},
		[]string{"XDG_DATA_HOME=/home/u/data"})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the client did not get the given environment")
	}
}
