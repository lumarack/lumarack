//go:build unix

package desktop

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestPrepareDataDirUnix(t *testing.T) {
	t.Parallel()
	base := t.TempDir()

	t.Run("creates 0700", func(t *testing.T) {
		t.Parallel()
		dir := filepath.Join(base, "new", "app")
		got, err := PrepareDataDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(got)
		if err != nil || fi.Mode().Perm() != 0o700 {
			t.Fatalf("mode = %v, %v", fi.Mode(), err)
		}
	})
	t.Run("narrows loose modes at every level", func(t *testing.T) {
		t.Parallel()
		dir := filepath.Join(base, "loose")
		if err := os.MkdirAll(filepath.Join(dir, "webview"), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(dir, "webview"), 0o755); err != nil { // #nosec G302 -- the loose mode under test
			t.Fatal(err)
		}
		f := filepath.Join(dir, "webview", "x")
		if err := os.WriteFile(f, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(f, 0o644); err != nil { // #nosec G302 -- the loose mode under test
			t.Fatal(err)
		}
		if _, err := PrepareDataDir(dir); err != nil {
			t.Fatal(err)
		}
		for path, want := range map[string]os.FileMode{dir: 0o700, filepath.Join(dir, "webview"): 0o700, f: 0o600} {
			if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != want {
				t.Errorf("%s mode = %v, %v; want %v", path, fi.Mode().Perm(), err, want)
			}
		}
	})
	t.Run("refuses a symlinked directory", func(t *testing.T) {
		t.Parallel()
		target := filepath.Join(base, "real")
		if err := os.Mkdir(target, 0o700); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(base, "link")
		if err := os.Symlink(target, link); err != nil {
			t.Skip(err)
		}
		if _, err := PrepareDataDir(link); !errors.Is(err, ErrReparsePoint) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("refuses a symlink anywhere inside", func(t *testing.T) {
		t.Parallel()
		dir := filepath.Join(base, "inner")
		if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/etc/passwd", filepath.Join(dir, "sub", "l")); err != nil {
			t.Skip(err)
		}
		if _, err := PrepareDataDir(dir); !errors.Is(err, ErrReparsePoint) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("refuses a hard-linked file", func(t *testing.T) {
		t.Parallel()
		dir := filepath.Join(base, "hard")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		outside := filepath.Join(base, "hard-outside")
		if err := os.WriteFile(outside, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(outside, filepath.Join(dir, "db")); err != nil {
			t.Skip(err)
		}
		if _, err := PrepareDataDir(dir); err == nil {
			t.Fatal("a file shared with another place was accepted")
		}
	})
}

func TestLockDataDir(t *testing.T) {
	t.Parallel()
	dir := newDataDir(t)
	l, err := LockDataDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LockDataDir(dir); !errors.Is(err, ErrDataInUse) {
		t.Fatalf("second lock: %v", err)
	}
	kc := &fakeKeychain{available: true, items: map[string][]byte{KeychainTarget(dir): []byte("k")}}
	if err := RemoveData(dir, kc); !errors.Is(err, ErrDataInUse) {
		t.Fatalf("RemoveData while locked: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, DBFileName)); err != nil {
		t.Fatalf("data removed while the app held the lock: %v", err)
	}
	if len(kc.items) != 1 {
		t.Fatal("the keychain entry was deleted while the app held the lock")
	}
	l.Release()
	l.Release()
	if err := RemoveData(dir, kc); err != nil {
		t.Fatalf("RemoveData after release: %v", err)
	}
}

func TestLockFileSymlinkRefused(t *testing.T) {
	t.Parallel()
	dir := newDataDir(t)
	if err := os.Symlink(filepath.Join(dir, DBFileName), filepath.Join(dir, LockFileName)); err != nil {
		t.Skip(err)
	}
	if _, err := LockDataDir(dir); err == nil {
		t.Fatal("followed a symlinked lock file")
	}
}
