package desktop

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func newDataDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "Lumarack")
	if err := os.MkdirAll(filepath.Join(dir, "backups"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{DBFileName, filepath.Join("backups", "a.db")} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestRemoveData(t *testing.T) {
	t.Parallel()
	dir := newDataDir(t)
	kc := &fakeKeychain{available: true, items: map[string][]byte{
		KeychainTarget(dir): []byte("key"),
		"other":             []byte("keep"),
	}}
	if err := RemoveData(dir, kc); err != nil {
		t.Fatalf("RemoveData: %v", err)
	}
	entries, err := os.ReadDir(filepath.Dir(dir))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("left behind: %v", entries)
	}
	if _, ok := kc.items[KeychainTarget(dir)]; ok {
		t.Fatal("keychain entry not deleted")
	}
	if _, ok := kc.items["other"]; !ok {
		t.Fatal("another keychain entry was deleted")
	}
}

func TestRemoveDataMissingDir(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "Lumarack")
	kc := &fakeKeychain{available: true, items: map[string][]byte{KeychainTarget(dir): []byte("key")}}
	if err := RemoveData(dir, kc); err != nil {
		t.Fatalf("RemoveData: %v", err)
	}
	if len(kc.items) != 0 {
		t.Fatal("keychain entry not deleted")
	}
}

func TestRemoveDataNoKeychain(t *testing.T) {
	t.Parallel()
	dir := newDataDir(t)
	if err := RemoveData(dir, &fakeKeychain{}); err != nil {
		t.Fatalf("RemoveData: %v", err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("data directory still there: %v", err)
	}
}

func TestRemoveDataRefusesFile(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "Lumarack")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RemoveData(path, &fakeKeychain{}); err == nil {
		t.Fatal("a file was accepted as the data directory")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("file removed: %v", err)
	}
}

func TestRemoveDataRefusesLink(t *testing.T) {
	t.Parallel()
	target := newDataDir(t)
	link := filepath.Join(t.TempDir(), "Lumarack")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks not available: %v", err)
	}
	kc := &fakeKeychain{available: true, items: map[string][]byte{KeychainTarget(link): []byte("key")}}
	if err := RemoveData(link, kc); !errors.Is(err, ErrReparsePoint) {
		t.Fatalf("got %v, want ErrReparsePoint", err)
	}
	if _, err := os.Stat(filepath.Join(target, DBFileName)); err != nil {
		t.Fatalf("link target changed: %v", err)
	}
	if len(kc.items) != 1 {
		t.Fatal("keychain entry deleted for a refused directory")
	}
}

func TestRemoveTreeDepthBound(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	p := root
	for range maxRemoveDepth + 1 {
		p = filepath.Join(p, "d")
	}
	if err := os.MkdirAll(p, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := removeTree(filepath.Join(root, "d"), 0); err == nil {
		t.Fatal("a tree deeper than the bound was removed")
	}
}

// Leftovers of an earlier, partial removal go too; look-alikes stay.
func TestRemoveDataLeftovers(t *testing.T) {
	t.Parallel()
	for _, withDir := range []bool{true, false} {
		root := t.TempDir()
		dir := filepath.Join(root, "Lumarack")
		if withDir {
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		left := filepath.Join(root, "Lumarack.removing-0123456789abcdef")
		keep := []string{"Lumarack.removing-short", "Lumarack2", "Other.removing-0123456789abcdef"}
		for _, name := range append([]string{filepath.Base(left)}, keep...) {
			if err := os.MkdirAll(filepath.Join(root, name, "backups"), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := RemoveData(dir, &fakeKeychain{}); err != nil {
			t.Fatalf("RemoveData (dir %v): %v", withDir, err)
		}
		if _, err := os.Stat(left); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("leftover still there (dir %v): %v", withDir, err)
		}
		for _, name := range keep {
			if _, err := os.Stat(filepath.Join(root, name)); err != nil {
				t.Fatalf("%s removed (dir %v): %v", name, withDir, err)
			}
		}
	}
}
