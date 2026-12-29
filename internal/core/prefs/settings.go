package prefs

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
)

// Bounds on the user's settings (R0.10).
const (
	// MinFontSize and MaxFontSize bound the terminal font size, as the
	// inherited setting terminal_font_size does.
	MinFontSize = 8
	MaxFontSize = 32
	// MinScrollback and MaxScrollback bound the terminal's scrollback lines.
	MinScrollback = 100
	MaxScrollback = 50_000
	// maxHostDefaults bounds the workspaces with a default folder.
	maxHostDefaults = 32
	// maxSettingsValue bounds the stored settings.
	maxSettingsValue = 8 << 10
)

// The values each choice may take. The page draws only what is listed.
var (
	// Themes are the app themes; "system" follows the operating system.
	Themes = []string{"system", "light", "dark", "midnight", "paper", "contrast"}
	// TerminalThemes are the terminal colour schemes; "app" follows the
	// app theme.
	TerminalThemes = []string{"app", "dracula", "nord", "gruvbox-dark", "gruvbox-light", "tomorrow", "tomorrow-night"}

	cursorStyles = []string{"block", "bar", "underline"}
	bells        = []string{"off", "visual", "sound"}
	hostClicks   = []string{"terminal", "details"}
	rdpOpens     = []string{"inside", "client"}
	placements   = []string{"top", "bottom"}
	environments = []string{"prod", "staging", "lab"}
)

// Settings is the user's own choices, global to all their workspaces. A
// field left out keeps the default. Workspace and instance policy is kept
// elsewhere and always wins.
type Settings struct {
	Theme           *string `json:"theme,omitempty"`
	TerminalTheme   *string `json:"terminalTheme,omitempty"`
	FontSize        *int    `json:"fontSize,omitempty"`
	CursorStyle     *string `json:"cursorStyle,omitempty"`
	CursorBlink     *bool   `json:"cursorBlink,omitempty"`
	Scrollback      *int    `json:"scrollback,omitempty"`
	CopyOnSelect    *bool   `json:"copyOnSelect,omitempty"`
	RightClickPaste *bool   `json:"rightClickPaste,omitempty"`
	Bell            *string `json:"bell,omitempty"`
	HostClick       *string `json:"hostClick,omitempty"`
	// RDPOpen is where Remote Desktop opens: inside Lumarack, the default,
	// or in this computer's own client (R0.19D).
	RDPOpen           *string `json:"rdpOpen,omitempty"`
	NewHostEnv        *string `json:"newHostEnvironment,omitempty"`
	Recover           *bool   `json:"recover,omitempty"`
	Reconnect         *bool   `json:"reconnect,omitempty"`
	StatsBar          *bool   `json:"statsBar,omitempty"`
	StatsPlacement    *string `json:"statsPlacement,omitempty"`
	MacroBar          *bool   `json:"macroBar,omitempty"`
	MacroBarPlacement *string `json:"macroBarPlacement,omitempty"`
	// ShowRecent and ShowFavourites show or hide the two shortcut
	// sections of the host tree; unset shows them.
	ShowRecent     *bool `json:"showRecent,omitempty"`
	ShowFavourites *bool `json:"showFavourites,omitempty"`
	// NewHostFolders maps a workspace ID to the folder a new host starts
	// in. The IDs are only stored and compared.
	NewHostFolders map[string]string `json:"newHostFolders,omitempty"`
}

// Validate checks every field that is set.
func (s Settings) Validate() error {
	choices := []struct {
		field string
		v     *string
		of    []string
	}{
		{"theme", s.Theme, Themes},
		{"terminalTheme", s.TerminalTheme, TerminalThemes},
		{"cursorStyle", s.CursorStyle, cursorStyles},
		{"bell", s.Bell, bells},
		{"hostClick", s.HostClick, hostClicks},
		{"rdpOpen", s.RDPOpen, rdpOpens},
		{"newHostEnvironment", s.NewHostEnv, environments},
		{"statsPlacement", s.StatsPlacement, placements},
		{"macroBarPlacement", s.MacroBarPlacement, placements},
	}
	for _, c := range choices {
		if c.v != nil && !slices.Contains(c.of, *c.v) {
			return invalid(c.field)
		}
	}
	if s.FontSize != nil && (*s.FontSize < MinFontSize || *s.FontSize > MaxFontSize) {
		return invalid("fontSize")
	}
	if s.Scrollback != nil && (*s.Scrollback < MinScrollback || *s.Scrollback > MaxScrollback) {
		return invalid("scrollback")
	}
	if len(s.NewHostFolders) > maxHostDefaults {
		return invalid("newHostFolders")
	}
	for ws, folder := range s.NewHostFolders {
		if !refPattern.MatchString(ws) || !refPattern.MatchString(folder) {
			return invalid("newHostFolders")
		}
	}
	return nil
}

// ParseSettings decodes settings strictly and validates them.
func ParseSettings(data []byte) (Settings, error) {
	var s Settings
	if len(data) > maxSettingsValue || decodeStrict(data, &s) != nil {
		return Settings{}, invalid("settings")
	}
	if err := s.Validate(); err != nil {
		return Settings{}, err
	}
	return s, nil
}

func validSettingsValue(data []byte) error {
	_, err := ParseSettings(data)
	return err
}

// Settings returns the user's settings; all unset when they saved none.
func (s *Service) Settings(ctx context.Context, userID string) (Settings, error) {
	raw, err := get(ctx, s.db, userID, "", KeySettings)
	if err != nil || raw == nil {
		return Settings{}, err
	}
	return ParseSettings(raw)
}

// SetSettings replaces the user's settings.
func (s *Service) SetSettings(ctx context.Context, userID string, v Settings) error {
	return s.store(ctx, userID, KeySettings, v)
}

// ResetSettings restores the defaults.
func (s *Service) ResetSettings(ctx context.Context, userID string) error {
	return s.remove(ctx, userID, KeySettings)
}

// store writes v, which put validates, as the user's global value of k.
func (s *Service) store(ctx context.Context, userID string, k Key, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("encoding preference %s: %w", k, err)
	}
	return s.update(ctx, userID, "", k, func([]byte) ([]byte, error) { return data, nil })
}

// remove deletes the user's global value of k.
func (s *Service) remove(ctx context.Context, userID string, k Key) error {
	return s.update(ctx, userID, "", k, func([]byte) ([]byte, error) { return nil, nil })
}
