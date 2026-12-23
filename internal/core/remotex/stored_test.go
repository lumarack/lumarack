package remotex

import (
	"errors"
	"testing"

	"github.com/lumarack/lumarack/internal/core/inventory"
)

// Who may be answered with a stored password: the host's own loopback over
// SSH, and otherwise only the path an admin allowed (T138).
func TestStoredAllowed(t *testing.T) {
	t.Parallel()
	ep := func(address, via string, allowed bool, path string) inventory.Endpoint {
		return inventory.Endpoint{Kind: inventory.KindVNC, Address: address, Remote: inventory.Remote{
			Via: via, Credential: "p", CredentialUnverified: allowed, CredentialPath: path}}
	}
	for name, tc := range map[string]struct {
		ep        inventory.Endpoint
		path, via string
		want      error
	}{
		"ssh loopback":            {ep("127.0.0.1", inventory.ViaSSH, false, "ssh"), PathSSH, "", nil},
		"ssh localhost":           {ep("localhost", inventory.ViaSSH, false, "ssh"), PathSSH, "", nil},
		"ssh elsewhere":           {ep("10.0.0.5", inventory.ViaSSH, false, "ssh"), PathSSH, "", ErrUnverified},
		"ssh elsewhere allowed":   {ep("10.0.0.5", inventory.ViaSSH, true, "ssh"), PathSSH, "", nil},
		"direct":                  {ep("10.0.0.5", "", false, "direct"), PathDirect, "", ErrUnverified},
		"direct allowed":          {ep("10.0.0.5", "", true, "direct"), PathDirect, "", nil},
		"a jump host set since":   {ep("10.0.0.5", "", true, "direct"), PathJump, "h2", ErrUnverified},
		"the allowed jump host":   {ep("10.0.0.5", "", true, "jump:h2"), PathJump, "h2", nil},
		"another jump host":       {ep("10.0.0.5", "", true, "jump:h2"), PathJump, "h3", ErrUnverified},
		"the jump host taken out": {ep("10.0.0.5", "", true, "jump:h2"), PathDirect, "", ErrUnverified},
		"no password":             {inventory.Endpoint{Kind: inventory.KindVNC}, PathDirect, "", ErrNoStored},
	} {
		got := storedAllowed(Target{Request: Request{Kind: inventory.KindVNC}, Endpoint: tc.ep, Path: tc.path, Via: tc.via})
		if !errors.Is(got, tc.want) {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}
