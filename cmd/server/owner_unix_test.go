//go:build unix

package main

import (
	"io/fs"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

type ownerInfo struct{ sys any }

func (ownerInfo) Name() string       { return "f" }
func (ownerInfo) Size() int64        { return 0 }
func (ownerInfo) Mode() fs.FileMode  { return 0o600 }
func (ownerInfo) ModTime() time.Time { return time.Time{} }
func (ownerInfo) IsDir() bool        { return false }
func (o ownerInfo) Sys() any         { return o.sys }

// Private files and the config file owned by another user are refused;
// the server's own user and root are fine (T1.7a follow-up, T39).
func TestForeignOwner(t *testing.T) {
	t.Parallel()
	self := uint32(os.Geteuid()) // #nosec G115 -- a test uid
	tests := []struct {
		name    string
		sys     any
		foreign bool
	}{
		{"self", &syscall.Stat_t{Uid: self}, false},
		{"root", &syscall.Stat_t{Uid: 0}, false},
		{"other", &syscall.Stat_t{Uid: self + 1}, self+1 != 0},
		{"unknown", nil, false},
	}
	for _, tc := range tests {
		uid, foreign := foreignOwner(ownerInfo{tc.sys})
		if foreign != tc.foreign || (foreign && uid != self+1) {
			t.Errorf("%s: foreignOwner = %d, %v", tc.name, uid, foreign)
		}
	}
}

// Both readers go through refuseForeignOwner; its message names the path
// and uid only.
func TestRefuseForeignOwner(t *testing.T) {
	t.Parallel()
	self := uint32(os.Geteuid()) // #nosec G115 -- a test uid
	if err := refuseForeignOwner("/k", ownerInfo{&syscall.Stat_t{Uid: self}}); err != nil {
		t.Fatalf("own file: %v", err)
	}
	if err := refuseForeignOwner("/k", ownerInfo{&syscall.Stat_t{Uid: self + 1}}); self+1 != 0 &&
		(err == nil || !strings.Contains(err.Error(), "/k is owned by uid")) {
		t.Fatalf("foreign file: %v", err)
	}
}
