package prefs

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Bounds on layouts (T9.2 Decision 5).
const (
	// MaxLayouts is how many layouts a user keeps in one workspace.
	MaxLayouts = 20
	// MaxLayoutBytes bounds one layout document.
	MaxLayoutBytes = 16 << 10
	// MaxNameRunes bounds a layout's name.
	MaxNameRunes = 64
	// MaxWindows bounds a layout's windows, the main window included: the
	// desktop's window cap.
	MaxWindows = 8
	// MaxTabs bounds one window's tabs.
	MaxTabs = 32
	// MaxTabPanes is how many panes one tab holds (the page's maxPanes).
	MaxTabPanes = 8
	// MaxPanes bounds a layout's panes in all.
	MaxPanes = 64
	// MinRatio and MaxRatio bound a split's ratio, as the page does.
	MinRatio = 0.2
	MaxRatio = 0.8
	// MaxScreen bounds a window's screen index.
	MaxScreen = 15
	// maxCoord bounds a window's position and size, in screen units.
	maxCoord = 100_000
	// maxLayoutsValue bounds the stored list: every layout at its largest
	// and its name, ID and time.
	maxLayoutsValue = MaxLayouts * (MaxLayoutBytes + 1024)
)

// Pane kinds, as the page names them.
const (
	KindTerminal = "terminal"
	KindFiles    = "sftp"
	// KindLocal is a terminal of this computer (desktop only, R0.11): it
	// names a shell's ID and no host or endpoint.
	KindLocal = "local"
	// KindVNC is a VNC screen (R0.11): a host and its VNC endpoint.
	KindVNC = "vnc"
	// KindRDP is a Remote Desktop inside Lumarack (R0.19D): a host and its
	// RDP endpoint.
	KindRDP = "rdp"
)

var (
	// refPattern is a host or endpoint ID as the page sends it. It is
	// only stored and compared, never used in a query of its own.
	refPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	// layoutIDPattern is the ID the service gives a layout.
	layoutIDPattern = regexp.MustCompile(`^[0-9a-f]{16}$`)
	// localShellPattern is a local shell's ID. It is only stored and
	// compared; the desktop looks it up in its own fixed list.
	localShellPattern = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)
)

// PaneRef is a pane by host and endpoint ID and kind, or for a local
// terminal by shell ID and kind: never a name, an address, a ticket or a
// terminal ID.
type PaneRef struct {
	Host     string `json:"host,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`
	Kind     string `json:"kind"`
	Shell    string `json:"shell,omitempty"`
}

func (p PaneRef) valid() bool {
	switch p.Kind {
	case KindTerminal, KindFiles, KindVNC, KindRDP:
		return refPattern.MatchString(p.Host) && refPattern.MatchString(p.Endpoint) && p.Shell == ""
	case KindLocal:
		return p.Host == "" && p.Endpoint == "" && localShellPattern.MatchString(p.Shell)
	default:
		return false
	}
}

// Node is a pane, or two parts side by side ("row") or one above the
// other ("column") with the first part's share of the space.
type Node struct {
	Pane  *PaneRef `json:"pane,omitempty"`
	Dir   string   `json:"dir,omitempty"`
	Ratio float64  `json:"ratio,omitempty"`
	A     *Node    `json:"a,omitempty"`
	B     *Node    `json:"b,omitempty"`
}

// Tab is one tab's split tree.
type Tab struct {
	Root Node `json:"root"`
}

// Placement is a desktop window's screen, by index, and its bounds
// relative to that screen's work area. The desktop clamps it to the
// screens it has when the layout is restored.
type Placement struct {
	Screen int `json:"screen"`
	X      int `json:"x"`
	Y      int `json:"y"`
	Width  int `json:"width"`
	Height int `json:"height"`
}

// Window is one window's tabs; Place is set only for desktop pop-outs.
type Window struct {
	Place *Placement `json:"place,omitempty"`
	Tabs  []Tab      `json:"tabs"`
}

// Document is a layout: the main window first, then the pop-outs.
type Document struct {
	Windows []Window `json:"windows"`
}

// Layout is one saved layout.
type Layout struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	OpenAtStart bool     `json:"openAtStart"`
	UpdatedAt   string   `json:"updatedAt"`
	Doc         Document `json:"layout"`
}

// layoutsValue is the stored value of KeyLayouts.
type layoutsValue struct {
	Layouts []Layout `json:"layouts"`
}

// decodeStrict decodes exactly one JSON value into dst, refusing unknown
// fields at every level.
func decodeStrict(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data")
	}
	return nil
}

// ParseDocument decodes a layout document strictly (at most
// MaxLayoutBytes, one object, no unknown fields) and validates it.
func ParseDocument(data []byte) (Document, error) {
	if len(data) > MaxLayoutBytes {
		return Document{}, invalid("layout")
	}
	var d Document
	if err := decodeStrict(data, &d); err != nil {
		return Document{}, invalid("layout")
	}
	if err := d.Validate(); err != nil {
		return Document{}, err
	}
	return d, nil
}

// Validate checks the document's shape and bounds.
func (d Document) Validate() error {
	if len(d.Windows) == 0 || len(d.Windows) > MaxWindows {
		return invalid("windows")
	}
	panes := 0
	for i, w := range d.Windows {
		// The main window may be empty when everything is in pop-outs;
		// a pop-out with nothing in it is not saved.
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
	if err != nil || len(data) > MaxLayoutBytes {
		return invalid("layout")
	}
	return nil
}

func (p Placement) valid() bool {
	in := func(v, lo, hi int) bool { return v >= lo && v <= hi }
	return in(p.Screen, 0, MaxScreen) && in(p.X, -maxCoord, maxCoord) && in(p.Y, -maxCoord, maxCoord) &&
		in(p.Width, 1, maxCoord) && in(p.Height, 1, maxCoord)
}

// count checks the node at depth and returns its panes. A tab holds at
// most MaxTabPanes, so a split tree is at most MaxTabPanes-1 deep.
func (n Node) count(depth int) (int, error) {
	if n.Pane != nil {
		if n.Dir != "" || n.Ratio != 0 || n.A != nil || n.B != nil || !n.Pane.valid() {
			return 0, invalid("pane")
		}
		return 1, nil
	}
	if depth >= MaxTabPanes-1 || (n.Dir != "row" && n.Dir != "column") || n.A == nil || n.B == nil ||
		n.Ratio < MinRatio || n.Ratio > MaxRatio {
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
		return 0, invalid("split")
	}
	return a + b, nil
}

// ValidName reports whether name is a layout name: 1 to 64 characters of
// text without control or format characters and without surrounding
// space.
func ValidName(name string) bool {
	if name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > MaxNameRunes ||
		strings.TrimSpace(name) != name {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return false
		}
	}
	return true
}

// validLayoutsValue checks a stored list of layouts.
func validLayoutsValue(data []byte) error {
	_, err := parseLayouts(data)
	return err
}

func parseLayouts(data []byte) (layoutsValue, error) {
	var v layoutsValue
	if data == nil {
		return v, nil
	}
	if err := decodeStrict(data, &v); err != nil {
		return layoutsValue{}, invalid("layouts")
	}
	if len(v.Layouts) > MaxLayouts {
		return layoutsValue{}, invalid("layouts")
	}
	ids, names := map[string]bool{}, map[string]bool{}
	start := false
	for _, l := range v.Layouts {
		folded := strings.ToLower(l.Name)
		if !layoutIDPattern.MatchString(l.ID) || ids[l.ID] || !ValidName(l.Name) || names[folded] ||
			(l.OpenAtStart && start) || len(l.UpdatedAt) > 64 {
			return layoutsValue{}, invalid("layouts")
		}
		if err := l.Doc.Validate(); err != nil {
			return layoutsValue{}, err
		}
		ids[l.ID], names[folded] = true, true
		start = start || l.OpenAtStart
	}
	return v, nil
}

// Layouts returns the user's layouts in the workspace, in the order they
// were created.
func (s *Service) Layouts(ctx context.Context, userID, workspaceID string) ([]Layout, error) {
	raw, err := get(ctx, s.db, userID, workspaceID, KeyLayouts)
	if err != nil {
		return nil, err
	}
	v, err := parseLayouts(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrCorrupt, KeyLayouts)
	}
	if v.Layouts == nil {
		v.Layouts = []Layout{}
	}
	return v.Layouts, nil
}

// Layout returns one of the user's layouts in the workspace.
func (s *Service) Layout(ctx context.Context, userID, workspaceID, id string) (Layout, error) {
	all, err := s.Layouts(ctx, userID, workspaceID)
	if err != nil {
		return Layout{}, err
	}
	for _, l := range all {
		if l.ID == id {
			return l, nil
		}
	}
	return Layout{}, ErrNotFound
}

// LayoutChange is a new layout's fields, or a layout's changed fields:
// nil leaves a field as it is (and, for a new layout, OpenAtStart off).
type LayoutChange struct {
	Name        *string
	Doc         *Document
	OpenAtStart *bool
}

// CreateLayout saves a new layout for the user in the workspace. Marking
// it open at start clears the mark on the others.
func (s *Service) CreateLayout(ctx context.Context, userID, workspaceID string, c LayoutChange) (Layout, error) {
	if c.Name == nil || c.Doc == nil {
		return Layout{}, invalid("layout")
	}
	id, err := newLayoutID()
	if err != nil {
		return Layout{}, err
	}
	var out Layout
	err = s.changeLayouts(ctx, userID, workspaceID, func(v *layoutsValue) error {
		if len(v.Layouts) >= MaxLayouts {
			return ErrTooMany
		}
		v.Layouts = append(v.Layouts, Layout{ID: id})
		i := len(v.Layouts) - 1
		if err := s.apply(v, i, c); err != nil {
			return err
		}
		out = v.Layouts[i]
		return nil
	})
	return out, err
}

// UpdateLayout changes one of the user's layouts in the workspace.
func (s *Service) UpdateLayout(ctx context.Context, userID, workspaceID, id string, c LayoutChange) (Layout, error) {
	var out Layout
	err := s.changeLayouts(ctx, userID, workspaceID, func(v *layoutsValue) error {
		for i := range v.Layouts {
			if v.Layouts[i].ID == id {
				if err := s.apply(v, i, c); err != nil {
					return err
				}
				out = v.Layouts[i]
				return nil
			}
		}
		return ErrNotFound
	})
	return out, err
}

// DeleteLayout deletes one of the user's layouts in the workspace.
func (s *Service) DeleteLayout(ctx context.Context, userID, workspaceID, id string) error {
	return s.changeLayouts(ctx, userID, workspaceID, func(v *layoutsValue) error {
		for i := range v.Layouts {
			if v.Layouts[i].ID == id {
				v.Layouts = append(v.Layouts[:i], v.Layouts[i+1:]...)
				return nil
			}
		}
		return ErrNotFound
	})
}

// apply checks c and applies it to layout i of v.
func (s *Service) apply(v *layoutsValue, i int, c LayoutChange) error {
	l := &v.Layouts[i]
	if c.Name != nil {
		if !ValidName(*c.Name) {
			return invalid("name")
		}
		for j, o := range v.Layouts {
			if j != i && strings.EqualFold(o.Name, *c.Name) {
				return ErrNameTaken
			}
		}
		l.Name = *c.Name
	}
	if c.Doc != nil {
		if err := c.Doc.Validate(); err != nil {
			return err
		}
		l.Doc = *c.Doc
	}
	if c.OpenAtStart != nil {
		if *c.OpenAtStart {
			for j := range v.Layouts {
				v.Layouts[j].OpenAtStart = false
			}
		}
		l.OpenAtStart = *c.OpenAtStart
	}
	l.UpdatedAt = s.now().UTC().Format(time.RFC3339)
	return nil
}

// changeLayouts runs change on the user's layouts in the workspace and
// stores the result, in one transaction; an empty list deletes the row.
func (s *Service) changeLayouts(ctx context.Context, userID, workspaceID string, change func(*layoutsValue) error) error {
	if workspaceID == "" || userID == "" {
		return invalid("workspace")
	}
	return s.update(ctx, userID, workspaceID, KeyLayouts, func(old []byte) ([]byte, error) {
		v, err := parseLayouts(old)
		if err != nil {
			return nil, fmt.Errorf("%w: %s", ErrCorrupt, KeyLayouts)
		}
		if err := change(&v); err != nil {
			return nil, err
		}
		if len(v.Layouts) == 0 {
			return nil, nil
		}
		data, err := json.Marshal(v)
		if err != nil {
			return nil, fmt.Errorf("encoding layouts: %w", err)
		}
		return data, nil
	})
}

// ValidLayoutID reports whether id has the shape of a layout's ID.
func ValidLayoutID(id string) bool { return layoutIDPattern.MatchString(id) }

func newLayoutID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("making a layout ID: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}
