package desktop

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// ErrDataInUse refuses to remove a data directory that Lumarack (or its
// WebView) still has open.
var ErrDataInUse = errors.New("the data directory is in use; close Lumarack and try again")

// RemoveData deletes the data directory dir and its keychain entry. Only the
// uninstaller's opt-in "Delete my data" calls it, through
// `lumarack-desktop.exe --remove-data` (T8.D5 Decision 5).
//
//   - A dir that is a link or junction is refused, so the removal never
//     follows one to another place.
//   - dir is first renamed to a unique sibling. Windows refuses to rename a
//     directory while a file inside it is open, so a running app (its
//     database, log or WebView profile) stops the removal before anything
//     is deleted, and nothing is left half-removed under the old name.
//   - The renamed tree is removed by removeTree, which deletes links and
//     junctions inside it without following them. (os.RemoveAll is not
//     used: in Go 1.27 on Windows it fails with "too many levels of
//     symbolic links" for any directory directly under %LOCALAPPDATA%.)
//   - The keychain entry is deleted once the rename has succeeded, even if
//     the tree could not be removed in full: the data is going away.
//   - Leftovers of an earlier removal that stopped part-way (siblings named
//     like the rename, removingPattern) are removed too, links refused.
//
// A missing dir is not an error; its keychain entry and leftovers are still
// removed.
func RemoveData(dir string, kc Keychain) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return fmt.Errorf("data directory: %w", err)
	}
	target := KeychainTarget(abs)
	switch err := refuseReparse(abs); {
	case errors.Is(err, os.ErrNotExist):
		return errors.Join(deleteKey(kc, target), removeLeftovers(abs))
	case err != nil:
		return fmt.Errorf("%s: %w", abs, err)
	}
	fi, err := os.Lstat(abs)
	if err != nil {
		return fmt.Errorf("data directory: %w", err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", abs)
	}

	// Where files can be removed while open (macOS, Linux) the rename above
	// would not notice a running app, so take its lock first (T10.4
	// Decision 8). The lock stays held through the removal.
	lock, err := LockDataDir(abs)
	switch {
	case errors.Is(err, ErrDataInUse):
		return err
	case err != nil:
		return fmt.Errorf("%w (%w)", ErrDataInUse, err)
	}
	defer lock.Release()

	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return fmt.Errorf("data directory: %w", err)
	}
	doomed := abs + ".removing-" + hex.EncodeToString(suffix[:])
	if err := os.Rename(abs, doomed); err != nil {
		return fmt.Errorf("%w (%w)", ErrDataInUse, err)
	}
	removeErr := removeTree(doomed, 0)
	if removeErr != nil {
		removeErr = fmt.Errorf("removing %s: %w", doomed, removeErr)
	}
	return errors.Join(removeErr, deleteKey(kc, target), removeLeftovers(abs))
}

// removingSuffix matches the sibling RemoveData renames dir to: the suffix
// ".removing-" and 16 lower-case hex digits.
var removingSuffix = regexp.MustCompile(`^\.removing-[0-9a-f]{16}$`)

// removeLeftovers removes siblings of abs that an earlier RemoveData renamed
// but could not delete in full. A link among them is refused, not followed.
func removeLeftovers(abs string) error {
	parent, base := filepath.Split(abs)
	entries, err := os.ReadDir(parent)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("looking for leftovers: %w", err)
	}
	var errs []error
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, base) || !removingSuffix.MatchString(name[len(base):]) {
			continue
		}
		path := filepath.Join(parent, name)
		if err := refuseReparse(path); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", path, err))
			continue
		}
		if err := removeTree(path, 0); err != nil {
			errs = append(errs, fmt.Errorf("removing %s: %w", path, err))
		}
	}
	return errors.Join(errs...)
}

func deleteKey(kc Keychain, target string) error {
	if !kc.Available() {
		return nil
	}
	if err := kc.Delete(target); err != nil {
		return fmt.Errorf("deleting the keychain entry: %w", err)
	}
	return nil
}

// maxRemoveDepth bounds removeTree's recursion; the data directory is a few
// levels deep.
const maxRemoveDepth = 32

// removeTree deletes path and everything below it. A link, junction or
// other reparse point is deleted itself, never followed: Lstat reports it as
// a symlink or irregular file, not a directory, and os.Remove removes the
// link (RemoveDirectory on a junction leaves its target alone).
func removeTree(path string, depth int) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fi.IsDir() && fi.Mode()&(os.ModeSymlink|os.ModeIrregular) == 0 {
		if depth >= maxRemoveDepth {
			return fmt.Errorf("%s: nested too deep", path)
		}
		entries, err := os.ReadDir(path)
		if err != nil {
			return err
		}
		var errs []error
		for _, e := range entries {
			errs = append(errs, removeTree(filepath.Join(path, e.Name()), depth+1))
		}
		if err := errors.Join(errs...); err != nil {
			return err
		}
	}
	if err := os.Remove(path); err != nil {
		// A read-only file: clear the attribute and try once more. Only for
		// a regular file: Chmod follows links.
		if !fi.Mode().IsRegular() {
			return err
		}
		if chErr := os.Chmod(path, 0o600); chErr != nil {
			return err
		}
		return os.Remove(path)
	}
	return nil
}
