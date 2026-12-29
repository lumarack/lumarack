package compose

import (
	"database/sql"
	"net"

	"github.com/lumarack/lumarack/internal/bmc/tlslegacy"
	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/netguard"
	"github.com/lumarack/lumarack/internal/core/remotex"
)

// Remote builds the service behind VNC and RDP endpoints (R0.11) from what
// Telnet takes: the same addresses are refused.
func Remote(db *sql.DB, c TelnetConfig, auditLog *audit.Log) *remotex.Service {
	g := netguard.Guard{Resolver: net.DefaultResolver, Dialer: &net.Dialer{}, Own: OwnPrefixes}
	if c.Self != nil {
		g.Reserved = c.Self.Prefixes
	}
	return remotex.New(remotex.Config{DB: db, Inventory: c.Inv, Authz: c.Authz, Vault: c.Vault, Audit: auditLog,
		SSH: remotex.SSHDialer{S: c.SSH}, Guard: g,
		Creds: c.Creds, TLS: tlslegacy.ShownCertificate})
}
