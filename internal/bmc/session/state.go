package session

import (
	"bytes"

	"github.com/lumarack/lumarack/internal/bmc/proxy"
)

// stateKey names an endpoint, whatever its address, pin or login.
type stateKey struct{ workspaceID, hostID, endpointID string }

func (k key) state() stateKey { return stateKey{k.workspaceID, k.hostID, k.endpointID} }

func (p *Pool) setState(k stateKey, st proxy.LoginState) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.setStateLocked(k, st)
}

// setStateLocked keeps how an endpoint's last login went. When the table is
// full the oldest entry makes room.
func (p *Pool) setStateLocked(k stateKey, st proxy.LoginState) {
	if _, ok := p.states[k]; !ok && len(p.states) >= maxBackoffKeys {
		var oldest stateKey
		first := true
		for o, v := range p.states {
			if first || v.At.Before(p.states[oldest].At) {
				oldest, first = o, false
			}
		}
		delete(p.states, oldest)
	}
	p.states[k] = st
}

// LoginState returns how the last automatic login to an endpoint went. The
// caller checked the right to the host.
func (p *Pool) LoginState(workspaceID, hostID, endpointID string) (proxy.LoginState, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	st, ok := p.states[stateKey{workspaceID, hostID, endpointID}]
	return st, ok
}

// sign is the answer that showed a session to be gone: the path that was
// asked for, without its query, and the status.
type sign struct {
	path   string
	status int
}

const maxSignPath = 128

// clean is s for the log and the audit event: printable ASCII, short, and
// nothing of the session in it, which a user could have typed into a path.
func (s sign) clean(e *entry) sign {
	b := make([]byte, 0, min(len(s.path), maxSignPath))
	for i := 0; i < len(s.path) && len(b) < maxSignPath; i++ {
		if c := s.path[i]; c > 0x20 && c < 0x7f {
			b = append(b, c)
		}
	}
	secrets := e.jar.Values()
	if e.auth != nil {
		secrets = append(secrets, e.auth.Key, e.auth.Ref)
		for k, vs := range e.auth.Headers {
			if k != "Referer" {
				secrets = append(secrets, vs...)
			}
		}
	}
	for _, v := range secrets {
		if len(v) >= minEcho && bytes.Contains([]byte(s.path), []byte(v)) {
			return sign{path: "hidden", status: s.status}
		}
	}
	return sign{path: string(b), status: s.status}
}
