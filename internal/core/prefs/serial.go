package prefs

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"unicode"
	"unicode/utf8"
)

// Bounds on the serial console preferences (T10.5 Decision 4).
const (
	// MaxSerialPorts bounds the remembered ports of a workspace.
	MaxSerialPorts = 64
	// MaxSerialLabelRunes bounds a port's label (a by-id name or a COM name).
	MaxSerialLabelRunes = 128
	// MaxSerialTargetRunes bounds a by-id link's remembered target.
	MaxSerialTargetRunes = 256
	// maxSerialValue bounds the stored value.
	maxSerialValue = 64 << 10
)

var (
	// serialHostPattern is a host's ID (a UUID as internal/id makes it).
	serialHostPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	// serialBauds are the standard rates a serial session may use; the
	// serialx package holds the authoritative list, and a value outside
	// it is refused when the port opens.
	serialBauds = []int{300, 600, 1200, 2400, 4800, 9600, 19200, 38400, 57600, 115200, 230400, 460800, 921600}
)

// SerialSettings are a port's remembered line settings.
type SerialSettings struct {
	Baud     int    `json:"baud"`
	DataBits int    `json:"data_bits"`
	Parity   string `json:"parity"`
	StopBits int    `json:"stop_bits"`
	Flow     string `json:"flow"`
}

// SerialPort is what is remembered for one port, keyed by its stable
// label. Target is the by-id link's target when it was saved, so a tie
// whose link now points elsewhere is shown as changed before the port
// opens (T10.5 Decision 4). It is stored as the page saw it (a link target
// or device name, not a secret) and is only compared, never opened. Host is a host of the workspace, or empty.
// None of it is inventory: it is not exported, synced or backed up
// beyond the database itself.
type SerialPort struct {
	Settings SerialSettings `json:"settings"`
	Host     string         `json:"host"`
	Target   string         `json:"target"`
}

// SerialPrefs is the user's remembered serial ports in one workspace.
type SerialPrefs struct {
	Ports map[string]SerialPort `json:"ports"`
}

// validSerialText reports whether s is 1 to limit characters of valid UTF-8
// without control, format or private-use characters.
func validSerialText(s string, limit int, allowEmpty bool) bool {
	if s == "" {
		return allowEmpty
	}
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > limit {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Co, r) ||
			unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) || r == utf8.RuneError {
			return false
		}
	}
	return true
}

// Validate checks the shape and bounds.
func (p SerialPrefs) Validate() error {
	if p.Ports == nil || len(p.Ports) > MaxSerialPorts {
		return invalid("serial_ports")
	}
	for label, v := range p.Ports {
		s := v.Settings
		switch {
		case !validSerialText(label, MaxSerialLabelRunes, false),
			!validSerialText(v.Target, MaxSerialTargetRunes, true),
			v.Host != "" && !serialHostPattern.MatchString(v.Host),
			!slices.Contains(serialBauds, s.Baud),
			s.DataBits != 7 && s.DataBits != 8,
			s.Parity != "none" && s.Parity != "even" && s.Parity != "odd",
			s.StopBits != 1 && s.StopBits != 2,
			s.Flow != "none" && s.Flow != "rtscts" && s.Flow != "xonxoff":
			return invalid("serial_ports")
		}
	}
	return nil
}

func validSerialValue(data []byte) error {
	_, err := parseSerialPrefs(data)
	return err
}

func parseSerialPrefs(data []byte) (SerialPrefs, error) {
	if data == nil {
		return SerialPrefs{Ports: map[string]SerialPort{}}, nil
	}
	var p SerialPrefs
	if err := decodeStrict(data, &p); err != nil {
		return SerialPrefs{}, invalid("serial_ports")
	}
	if err := p.Validate(); err != nil {
		return SerialPrefs{}, err
	}
	return p, nil
}

// ParseSerialPrefs decodes serial preferences strictly and validates them.
func ParseSerialPrefs(data []byte) (SerialPrefs, error) {
	if len(data) > maxSerialValue {
		return SerialPrefs{}, invalid("serial_ports")
	}
	return parseSerialPrefs(data)
}

// SerialPrefs returns the user's remembered ports in the workspace; an
// empty set when none are stored.
func (s *Service) SerialPrefs(ctx context.Context, userID, workspaceID string) (SerialPrefs, error) {
	if workspaceID == "" || userID == "" {
		return SerialPrefs{}, invalid("workspace")
	}
	raw, err := get(ctx, s.db, userID, workspaceID, KeySerialPorts)
	if err != nil {
		return SerialPrefs{}, err
	}
	return parseSerialPrefs(raw)
}

// SetSerialPrefs replaces the user's remembered ports in the workspace.
// An empty set deletes the row.
func (s *Service) SetSerialPrefs(ctx context.Context, userID, workspaceID string, p SerialPrefs) error {
	if workspaceID == "" || userID == "" {
		return invalid("workspace")
	}
	if err := p.Validate(); err != nil {
		return err
	}
	return s.update(ctx, userID, workspaceID, KeySerialPorts, func([]byte) ([]byte, error) {
		if len(p.Ports) == 0 {
			return nil, nil
		}
		data, err := json.Marshal(p)
		if err != nil {
			return nil, fmt.Errorf("encoding serial preferences: %w", err)
		}
		return data, nil
	})
}
