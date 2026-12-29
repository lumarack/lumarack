package prefs

import (
	"context"
	"encoding/json"
	"unicode"
	"unicode/utf8"
)

// The last session (R0.10, T103): the windows, tabs and panes a user had
// open, so that they can be opened again. It holds IDs, pane kinds, serial
// port labels and arrangement: never a name, an address, a ticket, a
// terminal ID, output or a secret. Nothing here connects: the page reads
// every host again and waits for a click.

// Bounds on the last session.
const (
	// maxSessionBytes bounds one document.
	maxSessionBytes = 32 << 10
	// maxPortLabel bounds a serial port's label.
	maxPortLabel = 128
)

// Pane kinds a last session holds beyond those of a layout.
const (
	KindTelnet = "telnet"
	KindSerial = "serial"
)

// SessionPane is one pane. Host is empty only for a serial pane that is
// tied to no host, and for a local terminal; Port is set only for a serial
// pane, Shell only for a local one, Endpoint only for the others.
type SessionPane struct {
	Workspace string `json:"workspace"`
	Host      string `json:"host,omitempty"`
	Endpoint  string `json:"endpoint,omitempty"`
	Kind      string `json:"kind"`
	Port      string `json:"port,omitempty"`
	Shell     string `json:"shell,omitempty"`
}

// SessionNode is a pane or a split, as Node is.
type SessionNode struct {
	Pane  *SessionPane `json:"pane,omitempty"`
	Dir   string       `json:"dir,omitempty"`
	Ratio float64      `json:"ratio,omitempty"`
	A     *SessionNode `json:"a,omitempty"`
	B     *SessionNode `json:"b,omitempty"`
}

// SessionTab is one tab's split tree.
type SessionTab struct {
	Root SessionNode `json:"root"`
}

// SessionWindow is one window's tabs; Place only for desktop pop-outs.
type SessionWindow struct {
	Place *Placement   `json:"place,omitempty"`
	Tabs  []SessionTab `json:"tabs"`
}

// LastSession is the main window first, then the pop-outs.
type LastSession struct {
	Windows []SessionWindow `json:"windows"`
}

func validPortLabel(s string) bool {
	if s == "" || len(s) > maxPortLabel || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

func (p SessionPane) valid() bool {
	if !refPattern.MatchString(p.Workspace) || (p.Shell != "" && p.Kind != KindLocal) {
		return false
	}
	switch p.Kind {
	case KindTerminal, KindFiles, KindTelnet, KindVNC, KindRDP:
		return refPattern.MatchString(p.Host) && refPattern.MatchString(p.Endpoint) && p.Port == ""
	case KindSerial:
		return (p.Host == "" || refPattern.MatchString(p.Host)) && p.Endpoint == "" && validPortLabel(p.Port)
	case KindLocal:
		return p.Host == "" && p.Endpoint == "" && p.Port == "" && localShellPattern.MatchString(p.Shell)
	default:
		return false
	}
}

// count checks the node at depth and returns its panes.
func (n SessionNode) count(depth int) (int, error) {
	if n.Pane != nil {
		if n.Dir != "" || n.Ratio != 0 || n.A != nil || n.B != nil || !n.Pane.valid() {
			return 0, invalid("pane")
		}
		return 1, nil
	}
	if (n.Dir != "row" && n.Dir != "column") || n.Ratio < MinRatio || n.Ratio > MaxRatio ||
		n.A == nil || n.B == nil || depth >= MaxTabPanes-1 {
		return 0, invalid("split")
	}
	a, err := n.A.count(depth + 1)
	if err != nil {
		return 0, err
	}
	b, err := n.B.count(depth + 1)
	if err != nil {
		return 0, err
	}
	if a+b > MaxTabPanes {
		return 0, invalid("panes")
	}
	return a + b, nil
}

// Validate checks the shape and bounds.
func (d LastSession) Validate() error {
	if len(d.Windows) == 0 || len(d.Windows) > MaxWindows {
		return invalid("windows")
	}
	panes := 0
	for i, w := range d.Windows {
		if len(w.Tabs) > MaxTabs || (i > 0 && len(w.Tabs) == 0) {
			return invalid("tabs")
		}
		if w.Place != nil && (i == 0 || !w.Place.valid()) {
			return invalid("place")
		}
		for _, t := range w.Tabs {
			n, err := t.Root.count(0)
			if err != nil {
				return err
			}
			panes += n
		}
	}
	if panes == 0 || panes > MaxPanes {
		return invalid("panes")
	}
	data, err := json.Marshal(d)
	if err != nil || len(data) > maxSessionBytes {
		return invalid("session")
	}
	return nil
}

// ParseLastSession decodes a last session strictly and validates it.
func ParseLastSession(data []byte) (LastSession, error) {
	var d LastSession
	if len(data) > maxSessionBytes || decodeStrict(data, &d) != nil {
		return LastSession{}, invalid("session")
	}
	if err := d.Validate(); err != nil {
		return LastSession{}, err
	}
	return d, nil
}

func validLastSessionValue(data []byte) error {
	_, err := ParseLastSession(data)
	return err
}

// LastSession returns the user's last session, and whether there is one.
func (s *Service) LastSession(ctx context.Context, userID string) (LastSession, bool, error) {
	raw, err := get(ctx, s.db, userID, "", KeyLastSession)
	if err != nil || raw == nil {
		return LastSession{}, false, err
	}
	d, err := ParseLastSession(raw)
	return d, err == nil, err
}

// SetLastSession replaces the user's last session.
func (s *Service) SetLastSession(ctx context.Context, userID string, d LastSession) error {
	return s.store(ctx, userID, KeyLastSession, d)
}

// ForgetLastSession deletes it.
func (s *Service) ForgetLastSession(ctx context.Context, userID string) error {
	return s.remove(ctx, userID, KeyLastSession)
}
