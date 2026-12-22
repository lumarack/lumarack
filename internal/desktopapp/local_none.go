//go:build !desktop

package desktopapp

import (
	"github.com/lumarack/lumarack/internal/api"
	"github.com/lumarack/lumarack/internal/core/audit"
)

// addLocalTerminal does nothing without the desktop build tag: no shell
// code is linked in.
func addLocalTerminal(*api.Config, Options, *audit.Log) (func(), error) { return func() {}, nil }

// addLocalFiles does nothing without the desktop build tag.
func addLocalFiles(*api.Config, Options, *audit.Log) func() { return func() {} }
