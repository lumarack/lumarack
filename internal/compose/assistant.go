package compose

import (
	"net"
	"strconv"

	"github.com/lumarack/lumarack/internal/core/assistant"
	"github.com/lumarack/lumarack/internal/core/netguard"
)

// Assistant builds the AI assistant (R0.12). A provider that is not a local
// model is held to the addresses Telnet may reach.
// ownPorts are listeners of Lumarack that Self does not name (the desktop's
// loopback listener).
func Assistant(c TelnetConfig, ownPorts ...int) *assistant.Service {
	g := netguard.Guard{Resolver: net.DefaultResolver, Dialer: &net.Dialer{}, Own: OwnPrefixes}
	ports := ownPorts
	if c.Self != nil {
		g.Reserved = c.Self.Prefixes
		for _, l := range c.Self.Listen {
			if _, p, err := net.SplitHostPort(l); err == nil {
				if n, err := strconv.Atoi(p); err == nil {
					ports = append(ports, n)
				}
			}
		}
	}
	return assistant.New(assistant.Deps{DB: c.DB, Inv: c.Inv, Authz: c.Authz, Vault: c.Vault, Audit: c.Audit, Guard: g, OwnPorts: ports})
}
