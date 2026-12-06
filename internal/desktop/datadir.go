package desktop

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// DBFileName is the desktop's database in the data directory, the same
// name the server uses.
const DBFileName = "lumarack.db"

// ErrReparsePoint refuses a data directory or database that is a link or
// junction: another user could point it elsewhere (T57).
var ErrReparsePoint = errors.New("is a link or junction")

// PrepareDataDir creates dir if needed and makes it private to the current
// user (T8.D1 Decision 7, T57). On Windows:
//   - a new directory is created with its private DACL already set (full
//     control for the user and SYSTEM only, inherited by every file);
//   - an existing one is checked and narrowed again through a handle that
//     does not follow links;
//   - if the existing DACL was not already the private one, every entry
//     inside is checked, since another user could have added one: a link,
//     a foreign owner, an extra hard link or an explicit entry for another
//     account stops the launch.
//
// On other systems it sets mode 0700. It refuses a directory, or an entry
// at its top level, that is a link or junction, and a directory owned by
// another user. It runs at every launch.
func PrepareDataDir(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("data directory: %w", err)
	}
	switch err := refuseReparse(abs); {
	case errors.Is(err, os.ErrNotExist):
		if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
			return "", fmt.Errorf("creating data directory: %w", err)
		}
		if err := createPrivate(abs); err != nil {
			return "", fmt.Errorf("creating data directory: %w", err)
		}
	case err != nil:
		return "", fmt.Errorf("data directory %s: %w", abs, err)
	}
	if err := restrict(abs); err != nil {
		return "", fmt.Errorf("data directory %s: %w", abs, err)
	}
	// The database, its journal, the log, backups\ and webview\ are all
	// top-level entries: none may be a link.
	entries, err := os.ReadDir(abs)
	if err != nil {
		return "", fmt.Errorf("data directory %s: %w", abs, err)
	}
	for _, e := range entries {
		if e.Type()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			return "", fmt.Errorf("%s: %w", filepath.Join(abs, e.Name()), ErrReparsePoint)
		}
	}
	return abs, nil
}
