package credential

import (
	"database/sql"

	"github.com/lumarack/lumarack/internal/core/audit"
)

// NewForTests is New without the check of addresses (T211), for tests of what
// comes after it. Only test files may name it (TestUnattendedCallers).
func NewForTests(db *sql.DB, log *audit.Log, v Vault, authz Authorizer) *Service {
	s := New(db, log, v, authz)
	s.anyAddress = true
	return s
}
