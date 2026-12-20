//go:build !linux && !windows

package desktop

import (
	"context"

	"github.com/lumarack/lumarack/internal/core/serialx"
)

// macOS (and any other platform) has no serial backend yet. A darwin one
// would be the Linux backend with TIOCGETA/TIOCSETA, /dev/cu.* and
// IOKit-free enumeration; it needs a Mac to verify, so it waits for
// T10.4c (T10.5a as built). Until then every call refuses with
// serialx.ErrUnsupported, which the picker shows as "not available on this
// platform".
type unsupportedSerial struct{}

// NewSerialBackend returns the serial backend of this OS: none here.
func NewSerialBackend() serialx.Backend { return unsupportedSerial{} }

func (unsupportedSerial) Enumerate(context.Context) ([]serialx.Found, error) {
	return nil, serialx.ErrUnsupported
}

func (unsupportedSerial) Open(context.Context, serialx.Found, serialx.Settings) (serialx.Device, error) {
	return nil, serialx.ErrUnsupported
}
