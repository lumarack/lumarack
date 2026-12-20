package compose

import (
	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/serialx"
)

// SerialConfig holds what the serial service needs from the desktop app.
type SerialConfig struct {
	Audit *audit.Log
	Authz *rbac.Service
	// Backend is the OS's (desktop.NewSerialBackend). The server never
	// builds this service: serial ports are the desktop's (T10.5, T94).
	Backend serialx.Backend
}

// Serial builds the serial console service (T10.5a). Only
// internal/desktopapp calls it.
func Serial(c SerialConfig) (*serialx.Service, error) {
	if c.Authz == nil {
		return nil, serialx.ErrInvalid
	}
	return serialx.New(serialx.Config{Backend: c.Backend, Audit: c.Audit, Authz: c.Authz})
}
