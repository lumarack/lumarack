package compose

import (
	"net"

	"github.com/lumarack/lumarack/internal/core/assistant"
	"github.com/lumarack/lumarack/internal/core/netguard"
)

// Assistant builds the AI assistant (R0.12). A provider that is not a local
// model is held to the addresses Telnet may reach.
func Assistant(c TelnetConfig) *assistant.Service {
	g := netguard.Guard{Resolver: net.DefaultResolver, Dialer: &net.Dialer{}, Own: OwnPrefixes}
	if c.Self != nil {
		g.Reserved = c.Self.Prefixes
	}
	return assistant.New(assistant.Deps{DB: c.DB, Inv: c.Inv, Authz: c.Authz, Vault: c.Vault, Audit: c.Audit, Guard: g})
}
