package prefs

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
)

// Bounds on the macro preferences (T9.5 Decisions 5 and 7).
const (
	// MaxSentMacros bounds the remembered revisions: one per shared macro
	// of a workspace.
	MaxSentMacros = 500
	// MaxMacroShortcuts bounds the shortcuts for shared macros: one per
	// letter and digit.
	MaxMacroShortcuts = 36
	// MaxPinnedMacros bounds the button bar.
	MaxPinnedMacros = 24
	// maxRevision bounds a remembered revision.
	maxRevision = math.MaxInt32
	// maxMacrosValue bounds the stored value.
	maxMacrosValue = 64 << 10
)

var (
	// macroIDPattern is a macro's ID (a UUID as internal/id makes it).
	macroIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	// macroShortcutPattern is a shortcut: Ctrl+Alt and a letter or digit.
	macroShortcutPattern = regexp.MustCompile(`^Ctrl\+Alt\+[A-Z0-9]$`)
)

// MacroPrefs is the user's macro state in one workspace. IDs are only
// stored and compared; the client drops those of macros that are gone.
type MacroPrefs struct {
	// Sent is the revision of each shared macro the user last sent, for
	// the change flag.
	Sent map[string]int `json:"sent"`
	// Shortcuts are the user's shortcuts for shared macros; a personal
	// macro keeps its shortcut on its own row.
	Shortcuts map[string]string `json:"shortcuts"`
	// Pinned are the macros on the button bar, in order.
	Pinned []string `json:"pinned"`
}

// Validate checks the shape and bounds.
func (p MacroPrefs) Validate() error {
	if len(p.Sent) > MaxSentMacros || len(p.Shortcuts) > MaxMacroShortcuts || len(p.Pinned) > MaxPinnedMacros {
		return invalid("macros")
	}
	for id, rev := range p.Sent {
		if !macroIDPattern.MatchString(id) || rev < 1 || rev > maxRevision {
			return invalid("macros")
		}
	}
	keys := map[string]bool{}
	for id, k := range p.Shortcuts {
		if !macroIDPattern.MatchString(id) || !macroShortcutPattern.MatchString(k) || keys[k] {
			return invalid("macros")
		}
		keys[k] = true
	}
	pinned := map[string]bool{}
	for _, id := range p.Pinned {
		if !macroIDPattern.MatchString(id) || pinned[id] {
			return invalid("macros")
		}
		pinned[id] = true
	}
	return nil
}

func validMacrosValue(data []byte) error {
	_, err := parseMacroPrefs(data)
	return err
}

func parseMacroPrefs(data []byte) (MacroPrefs, error) {
	p := MacroPrefs{}
	if data != nil {
		if err := decodeStrict(data, &p); err != nil {
			return MacroPrefs{}, invalid("macros")
		}
		if err := p.Validate(); err != nil {
			return MacroPrefs{}, err
		}
	}
	if p.Sent == nil {
		p.Sent = map[string]int{}
	}
	if p.Shortcuts == nil {
		p.Shortcuts = map[string]string{}
	}
	if p.Pinned == nil {
		p.Pinned = []string{}
	}
	return p, nil
}

// ParseMacroPrefs decodes macro preferences strictly and validates them.
func ParseMacroPrefs(data []byte) (MacroPrefs, error) {
	if len(data) > maxMacrosValue {
		return MacroPrefs{}, invalid("macros")
	}
	return parseMacroPrefs(data)
}

// MacroPrefs returns the user's macro preferences in the workspace; empty
// ones when none are stored.
func (s *Service) MacroPrefs(ctx context.Context, userID, workspaceID string) (MacroPrefs, error) {
	if workspaceID == "" || userID == "" {
		return MacroPrefs{}, invalid("workspace")
	}
	raw, err := get(ctx, s.db, userID, workspaceID, KeyMacros)
	if err != nil {
		return MacroPrefs{}, err
	}
	return parseMacroPrefs(raw)
}

// SetMacroPrefs replaces the user's macro preferences in the workspace.
// Empty preferences delete the row.
func (s *Service) SetMacroPrefs(ctx context.Context, userID, workspaceID string, p MacroPrefs) error {
	if workspaceID == "" || userID == "" {
		return invalid("workspace")
	}
	if err := p.Validate(); err != nil {
		return err
	}
	return s.update(ctx, userID, workspaceID, KeyMacros, func([]byte) ([]byte, error) {
		if len(p.Sent) == 0 && len(p.Shortcuts) == 0 && len(p.Pinned) == 0 {
			return nil, nil
		}
		v, _ := parseMacroPrefs(nil)
		if p.Sent != nil {
			v.Sent = p.Sent
		}
		if p.Shortcuts != nil {
			v.Shortcuts = p.Shortcuts
		}
		if p.Pinned != nil {
			v.Pinned = p.Pinned
		}
		data, err := json.Marshal(v)
		if err != nil {
			return nil, fmt.Errorf("encoding macro preferences: %w", err)
		}
		return data, nil
	})
}
