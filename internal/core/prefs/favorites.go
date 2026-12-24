package prefs

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
)

// Favourite and recently opened hosts (R0.10), per user and workspace:
// host IDs only. They grant nothing; what a list shows is read through the
// caller's visible set.

// Bounds on the two lists.
const (
	MaxFavorites = 200
	MaxRecent    = 20
	// maxHostListValue holds MaxFavorites IDs of 64 bytes.
	maxHostListValue = 16 << 10
)

type hostList struct {
	Hosts []string `json:"hosts"`
}

func validHostList(limit int) func([]byte) error {
	return func(data []byte) error {
		var l hostList
		if decodeStrict(data, &l) != nil || len(l.Hosts) > limit {
			return invalid("hosts")
		}
		seen := make(map[string]bool, len(l.Hosts))
		for _, h := range l.Hosts {
			if !refPattern.MatchString(h) || seen[h] {
				return invalid("hosts")
			}
			seen[h] = true
		}
		return nil
	}
}

// HostList returns the user's list k (KeyFavorites or KeyRecent) in the
// workspace, newest first.
func (s *Service) HostList(ctx context.Context, userID, workspaceID string, k Key) ([]string, error) {
	raw, err := get(ctx, s.db, userID, workspaceID, k)
	if err != nil || raw == nil {
		return nil, err
	}
	var l hostList
	if err := decodeStrict(raw, &l); err != nil {
		return nil, fmt.Errorf("%w: %s", ErrCorrupt, k)
	}
	return l.Hosts, nil
}

// SetFavorite adds the host to the favourites, or removes it.
func (s *Service) SetFavorite(ctx context.Context, userID, workspaceID, hostID string, on bool) error {
	return s.changeHostList(ctx, userID, workspaceID, KeyFavorites, hostID, on, false)
}

// AddRecent puts the host first in the recently opened list, dropping the
// oldest beyond MaxRecent.
func (s *Service) AddRecent(ctx context.Context, userID, workspaceID, hostID string) error {
	return s.changeHostList(ctx, userID, workspaceID, KeyRecent, hostID, true, true)
}

// ClearRecent empties the user's recently opened list in the workspace.
// Favourites stay.
func (s *Service) ClearRecent(ctx context.Context, userID, workspaceID string) error {
	return s.update(ctx, userID, workspaceID, KeyRecent, func([]byte) ([]byte, error) { return nil, nil })
}

func (s *Service) changeHostList(ctx context.Context, userID, workspaceID string, k Key, hostID string,
	on, rotate bool) error {
	if !refPattern.MatchString(hostID) {
		return invalid("host")
	}
	return s.update(ctx, userID, workspaceID, k, func(old []byte) ([]byte, error) {
		var l hostList
		if old != nil {
			if err := decodeStrict(old, &l); err != nil {
				l = hostList{}
			}
		}
		l.Hosts = slices.DeleteFunc(l.Hosts, func(h string) bool { return h == hostID })
		if on {
			l.Hosts = append([]string{hostID}, l.Hosts...)
		}
		if rotate && len(l.Hosts) > MaxRecent {
			l.Hosts = l.Hosts[:MaxRecent]
		}
		if len(l.Hosts) == 0 {
			return nil, nil
		}
		return json.Marshal(l)
	})
}
