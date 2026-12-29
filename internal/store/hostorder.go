package store

import (
	"database/sql/driver"
	"encoding/hex"
	"errors"
	"net/netip"
	"strings"
	"sync"

	"modernc.org/sqlite"
)

// HostOrder is the key hosts are sorted by (R0.19): names first, ignoring
// ASCII case, then hosts named by an IPv4 address and then by an IPv6 address,
// in the order of their numbers. Keys compare byte by byte. SQL has it as
// host_order(name).
func HostOrder(name string) string {
	if a, err := netip.ParseAddr(name); err == nil {
		a = a.Unmap()
		kind := "2"
		if a.Is4() {
			kind = "1"
		}
		return kind + hex.EncodeToString(a.AsSlice())
	}
	return "0" + strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, name)
}

// registerHostOrder gives SQLite the function. The driver keeps functions for
// the whole process, for every connection opened from then on.
var registerHostOrder = sync.OnceValue(func() error {
	return sqlite.RegisterDeterministicScalarFunction("host_order", 1, func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
		switch v := args[0].(type) {
		case nil:
			return nil, nil
		case string:
			return HostOrder(v), nil
		}
		return nil, errors.New("host_order needs text")
	})
})
