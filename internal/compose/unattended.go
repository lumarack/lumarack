package compose

import (
	"context"
	"database/sql"
	"log/slog"
	"net"

	"github.com/lumarack/lumarack/internal/core/alerts"
	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/fleet"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/netguard"
	"github.com/lumarack/lumarack/internal/core/notify"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/redfish"
	"github.com/lumarack/lumarack/internal/core/schedule"
	"github.com/lumarack/lumarack/internal/core/sshx"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// UnattendedConfig is what runs without a user is built from.
type UnattendedConfig struct {
	DB        *sql.DB
	Audit     *audit.Log
	Authz     *rbac.Service
	Users     *auth.Service
	Inventory *inventory.Service
	SSH       *sshx.Service
	Redfish   *redfish.Service
	Runs      *fleet.Service
	Vault     *vault.Service
	// Self holds Lumarack's own addresses, where no message is sent (nil on
	// the desktop, whose own are refused as loopback).
	Self *SelfAddrs
	// Ready, when set, gates all of it: the desktop runs nothing while locked.
	Ready  func(context.Context) bool
	Logger *slog.Logger
	// OpenKeys lets the checks use SSH keys the user opened: on the desktop
	// only, whose one user sits in front of it (T221).
	OpenKeys bool
}

// Unattended is everything that runs by itself for a workspace (R0.17): checks
// for alerts, schedules, and the messages of both.
type Unattended struct {
	Alerts    *alerts.Service
	Channels  *notify.Service
	Schedules *schedule.Service
}

// StartUnattended builds and starts it. The returned function stops it, and
// must run before the run engine and the database close.
func StartUnattended(ctx context.Context, c UnattendedConfig) (*Unattended, func(), error) {
	g := netguard.Guard{Resolver: net.DefaultResolver, Dialer: &net.Dialer{}, Own: OwnPrefixes}
	if c.Self != nil {
		g.Reserved = c.Self.Prefixes
	}
	u := &Unattended{Channels: notify.New(notify.Config{DB: c.DB, Audit: c.Audit, Authz: c.Authz, Vault: c.Vault, Guard: g, Logger: c.Logger, Ready: c.Ready})}
	u.Alerts = alerts.New(alerts.Config{DB: c.DB, Audit: c.Audit, Authz: c.Authz, Users: c.Users, SSH: c.SSH, Inventory: c.Inventory, BMCs: c.Redfish,
		Vault: c.Vault, Outbox: u.Channels, Logger: c.Logger, Ready: c.Ready, OpenKeys: c.OpenKeys})
	u.Schedules = schedule.New(schedule.Config{DB: c.DB, Audit: c.Audit, Authz: c.Authz, Users: c.Users, Runs: c.Runs, Vault: c.Vault, Outbox: u.Channels,
		Logger: c.Logger, Ready: c.Ready})
	if err := u.Schedules.Recover(ctx); err != nil {
		return nil, nil, err
	}
	c.Runs.OnEnd(u.Schedules.Ended)
	u.Alerts.Start(ctx)
	u.Schedules.Start(ctx)
	u.Channels.Start(ctx)
	return u, func() {
		u.Schedules.Close()
		u.Alerts.Close()
		u.Channels.Close()
	}, nil
}
