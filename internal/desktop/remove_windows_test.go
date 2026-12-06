//go:build windows

package desktop

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// An open file inside (the running app's database) stops the removal
// before anything is deleted.
func TestRemoveDataInUse(t *testing.T) {
	t.Parallel()
	dir := newDataDir(t)
	f, err := os.Open(filepath.Join(dir, DBFileName)) // #nosec G304 -- test file under t.TempDir
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	kc := &fakeKeychain{available: true, items: map[string][]byte{KeychainTarget(dir): []byte("key")}}
	if err := RemoveData(dir, kc); !errors.Is(err, ErrDataInUse) {
		t.Fatalf("got %v, want ErrDataInUse", err)
	}
	for _, name := range []string{DBFileName, filepath.Join("backups", "a.db")} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("%s removed: %v", name, err)
		}
	}
	if len(kc.items) != 1 {
		t.Fatal("keychain entry deleted while the data was in use")
	}
}

// A junction inside the data directory is removed, not followed.
func TestRemoveDataKeepsJunctionTarget(t *testing.T) {
	t.Parallel()
	dir := newDataDir(t)
	outside := t.TempDir()
	keep := filepath.Join(outside, "keep.txt")
	if err := os.WriteFile(keep, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.CommandContext(t.Context(), "cmd", "/c", "mklink", "/J", // #nosec G204 -- fixed test command
		filepath.Join(dir, "backups", "j"), outside).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v\n%s", err, out)
	}
	if err := RemoveData(dir, &fakeKeychain{}); err != nil {
		t.Fatalf("RemoveData: %v", err)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatalf("junction target removed: %v", err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("data directory still there: %v", err)
	}
}

// os.RemoveAll fails directly under %LOCALAPPDATA% in Go 1.27, where the
// real data directory lives; removeTree must not.
func TestRemoveTreeUnderLocalAppData(t *testing.T) {
	t.Parallel()
	base, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil {
		t.Skipf("no LocalAppData: %v", err)
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "lumarack-test-"+hex.EncodeToString(b[:]))
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = removeTree(dir, 0) })
	ro := filepath.Join(dir, "sub", "read-only")
	if err := os.WriteFile(ro, []byte("x"), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := removeTree(dir, 0); err != nil {
		t.Fatalf("removeTree: %v", err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("still there: %v", err)
	}
}
