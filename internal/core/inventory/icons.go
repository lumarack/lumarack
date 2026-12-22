package inventory

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Icons are the host icons a user may pick (R0.10). The page draws its own
// glyph for each; a name that is not listed is never stored or drawn.
var Icons = []string{
	"linux", "ubuntu", "debian", "fedora", "redhat", "centos", "rocky", "alma", "suse", "arch", "alpine",
	"mint", "raspberry", "freebsd", "openbsd", "netbsd", "windows", "macos",
	"switch", "router", "firewall", "storage", "hypervisor", "server", "workstation", "printer", "ups",
	"database", "container", "cloud",
}

// ErrInvalidIcon means a name that is not on the list.
var ErrInvalidIcon = errors.New("unknown icon")

// validIcon accepts a listed icon, or "" for automatic.
func validIcon(name string) bool { return name == "" || slices.Contains(Icons, name) }

// maxBanner bounds an SSH version banner (RFC 4253 allows 255 bytes).
const maxBanner = 255

// bannerIcons maps a fragment of an SSH version banner to an icon, first
// match first.
var bannerIcons = []struct{ fragment, icon string }{
	{"raspbian", "raspberry"},
	{"ubuntu", "ubuntu"},
	{"debian", "debian"},
	{"for_windows", "windows"},
	{"freebsd", "freebsd"},
	{"netbsd", "netbsd"},
	{"openbsd", "openbsd"},
	{"cisco", "switch"},
	{"rosssh", "router"},
}

// IconFromBanner names the icon an SSH server's version banner suggests,
// or "". The banner is hostile input (T109): only a name of the fixed list
// ever comes out of it.
func IconFromBanner(banner string) string {
	if len(banner) > maxBanner {
		return ""
	}
	b := strings.ToLower(banner)
	for _, m := range bannerIcons {
		if strings.Contains(b, m.fragment) {
			return m.icon
		}
	}
	return ""
}

// DetectIcon remembers what banner suggests for the host of a connection
// that just succeeded. It changes only how the host is drawn, so it is not
// audited; a banner that suggests nothing leaves the last answer.
func (s *Service) DetectIcon(ctx context.Context, workspaceID, hostID, banner string) error {
	icon := IconFromBanner(banner)
	if icon == "" {
		return nil
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE hosts SET detected_icon = ?1
		WHERE workspace_id = ?2 AND id = ?3 AND detected_icon <> ?1`, icon, workspaceID, hostID); err != nil {
		return fmt.Errorf("writing detected icon: %w", err)
	}
	return nil
}
