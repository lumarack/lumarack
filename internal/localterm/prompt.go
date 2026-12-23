//go:build desktop

package localterm

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/lumarack/lumarack/internal/shellprompt"
)

// Setup is how a shell is started with the Lumarack prompt (R0.12). The zero
// value starts it as it is.
type Setup struct {
	Look shellprompt.Look
	// RCFile is bash's setup file in the app's data directory, for the
	// shells of this computer that read one.
	RCFile string
}

// setup writes bash's setup file for the style. It is this computer's own
// data directory: nothing is written on any other machine.
func (s *Service) setup(style shellprompt.Style) (Setup, error) {
	out := Setup{Look: shellprompt.Look{Style: style}}
	if style == shellprompt.Off {
		return out, nil
	}
	out.RCFile = filepath.Join(s.cfg.Dir, "prompt-"+string(style)+".bashrc")
	if err := os.WriteFile(out.RCFile, []byte(shellprompt.BashRC(out.Look)), 0o600); err != nil {
		return Setup{}, fmt.Errorf("writing the prompt setup: %w", err)
	}
	return out, nil
}
