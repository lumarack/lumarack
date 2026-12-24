package compose

import (
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/login"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/redfish"
	"github.com/lumarack/lumarack/internal/core/remotex"
	"github.com/lumarack/lumarack/internal/core/sshx"
)

// Logins joins the services that enter, assign and try the logins of hosts
// (R0.13).
func Logins(creds *credential.Service, inv *inventory.Service, authz *rbac.Service, ssh *sshx.Service, bmc *redfish.Service,
	vnc *remotex.Service) *login.Service {
	return &login.Service{Creds: creds, Inv: inv, Authz: authz, SSH: ssh, BMC: bmc, VNC: vnc, Keys: ssh}
}
