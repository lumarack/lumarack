package store

import (
	"errors"

	"modernc.org/sqlite"
)

// Primary SQLite result codes for a database held by another connection.
const (
	sqliteBusy   = 5
	sqliteLocked = 6
)

// IsBusy reports whether err means the database stayed locked by another
// connection or process for longer than the busy timeout.
func IsBusy(err error) bool {
	var e *sqlite.Error
	if !errors.As(err, &e) {
		return false
	}
	code := e.Code() & 0xff
	return code == sqliteBusy || code == sqliteLocked
}
