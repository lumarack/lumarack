package compose

import (
	"context"
	"database/sql"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/login"
	"github.com/lumarack/lumarack/internal/core/loginaddress"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/redfish"
	"github.com/lumarack/lumarack/internal/core/remotex"
	"github.com/lumarack/lumarack/internal/core/sshx"
)

// Logins joins the services that enter, assign and try the logins of hosts
// (R0.13).
func Logins(creds *credential.Service, inv *inventory.Service, authz *rbac.Service, ssh *sshx.Service, bmc *redfish.Service,
	vnc *remotex.Service, addresses *loginaddress.Service) *login.Service {
	return &login.Service{Creds: creds, Inv: inv, Authz: authz, SSH: ssh, BMC: bmc, VNC: vnc, Keys: ssh, Typed: addresses.Typed}
}

// LoginAddresses keeps where saved passwords may go (R0.17, T211), and first
// takes over the addresses in use since before that was asked. Call it before
// anything connects.
func LoginAddresses(ctx context.Context, db *sql.DB, log *audit.Log, authz *rbac.Service, inv *inventory.Service,
	creds *credential.Service) (*loginaddress.Service, error) {
	s := &loginaddress.Service{DB: db, Audit: log, Authz: authz, Inventory: inv, Creds: creds}
	return s, s.Seed(ctx)
}
